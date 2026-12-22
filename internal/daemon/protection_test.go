package daemon

import (
	"bytes"
	"crypto/ed25519"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationpath"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

func installProtection(t *testing.T, b *reachNode, state dp.State) {
	t.Helper()
	key := b.keys.Sign
	raw, err := dp.Sign(&dp.Change{
		V: 1, Type: dp.ChangeType, Domain: "example", ReceiverNode: b.cfg.NodeID, Revision: 1,
		PrevDigest: dp.GenesisDigest, DefaultState: dp.Disabled, Rules: []dp.Rule{{
			Operation: "send.text", MessageKind: "msg.text", RepresentedAgent: "operator", DestinationAgent: "worker", State: state,
		}}, IssuedAt: ids.Now(), KeyID: identity.Fingerprint(key.Public().(ed25519.PublicKey)),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	s, err := dp.CreateStore(filepath.Join(b.dataDir, "state", "protection"), filepath.Join(b.dataDir, "protected", "protection.head"), key, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	b.cfg.ProtectionEnabled = true
	b.protection, err = loadProtection(b.dataDir, b.cfg, b.keys)
	if err != nil {
		t.Fatal(err)
	}
}

func TestLoadProtection(t *testing.T) {
	_, b, _, _ := receiptNodes(t)
	if s, err := loadProtection(b.dataDir, b.cfg, nil); s != nil || err != nil {
		t.Fatal(s, err)
	}
	b.cfg.ProtectionEnabled = true
	fail := func() {
		t.Helper()
		if s, err := loadProtection(b.dataDir, b.cfg, b.keys); s != nil || err == nil {
			t.Fatal("expected startup refusal")
		}
	}
	fail()
	installProtection(t, b, dp.RequiredFresh)
	if state, err := b.protection.Resolve("send.text", "msg.text", "operator", "worker"); state != dp.RequiredFresh || err != nil {
		t.Fatal(state, err)
	}
	b.cfg.NodeID = "other"
	fail()
	b.cfg.NodeID = "b"
	if err := os.WriteFile(filepath.Join(b.dataDir, "protected", "protection.head"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	fail()
	b.cfg.ProtectionEnabled = false
	if s, err := loadProtection(b.dataDir, b.cfg, nil); s != nil || err != nil {
		t.Fatal(s, err)
	}
}

func signedProtectionText(t *testing.T, a *reachNode) (*envelope.Envelope, envelope.Wrapper) {
	t.Helper()
	e, raw, err := a.makeEnvelope("b", envelope.KindText, []byte("private-secret"), "text/plain", envOpts{FromAgent: "operator", ToAgent: "worker", Deadline: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return e, envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: raw}
}

func TestProtectionSync(t *testing.T) {
	for _, state := range []dp.State{dp.Disabled, dp.Observe, dp.RequiredFresh, dp.RequiredBounded} {
		t.Run(string(state), func(t *testing.T) {
			a, b, _, _ := receiptNodes(t)
			installProtection(t, b, state)
			var logs bytes.Buffer
			b.log = slog.New(slog.NewTextHandler(&logs, nil))
			for path, p := range map[string]delegationpath.Path{pathPushedByPeer: delegationpath.SyncRequest, pathPull: delegationpath.SyncResponse} {
				e, w := signedProtectionText(t, a)
				want, status := "", store.AnswerAccepted
				if dp.IsEnforced(state) {
					want, status = "protected_required", store.AnswerRejected
				}
				if v := b.validateInboundPath("a", e, w.Envelope, p); v.reason != want {
					t.Fatalf("%s verdict: %+v", p, v)
				}
				logs.Reset()
				ans := b.acceptInbound("a", w, path)
				_, stored := b.st.GetIn("a", e.MsgID)
				if ans.Reason != want || stored != (want == "") || ans.Status != status {
					t.Fatalf("%s answer %+v stored %t", p, ans, stored)
				}
				if state == dp.Observe {
					decision, err := delegationpath.Evaluate(delegationpath.Request{
						Path: p, Selector: b.protection, OuterKind: string(e.Kind), Operation: "send.text",
						MessageKind: string(e.Kind), RepresentedAgent: e.FromAgent, DestinationAgent: e.ToAgent,
					})
					if err != nil || decision.Action != delegationpath.Observe || decision.ClaimsEnforcement() || decision.Enforced || decision.AllowsProtectedOnly {
						t.Fatal(decision, err)
					}
					for _, field := range []string{"protected observation", "path=" + string(p), "msg_id=" + e.MsgID, "kind=msg.text", "state=observe", "operation=send.text", "represented_agent=operator", "destination_agent=worker"} {
						if !strings.Contains(logs.String(), field) {
							t.Errorf("missing %s in %s", field, logs.String())
						}
					}
					for _, term := range []string{"secret", "payload", "ciphertext", "enforced", "protected_only", e.Payload.CT, e.Sig} {
						if strings.Contains(logs.String(), term) {
							t.Error("unsafe observation log")
						}
					}
				} else if strings.Contains(logs.String(), "protected observation") {
					t.Error("unexpected observation")
				}
				protected, offer := protectedOffer(t, a, b)
				ans = b.acceptInbound("a", offer, path)
				if _, ok := b.st.GetIn("a", protected.MsgID); ok || ans.Status != store.AnswerRejected || ans.Reason != "protected_not_enabled" || receiptRowsFor(b, protected.MsgID) != 0 {
					t.Fatal(ans)
				}
				if len(ans.Receipt) > 0 {
					rc, err := a.verifyAnswerReceipt("b", ans)
					if err != nil || rc.Stage != envelope.StageRejected || rc.Detail != ans.Reason {
						t.Fatal(rc, err)
					}
				}
			}
		})
	}
}

func TestProtectionBeforeDedupe(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	e, w := signedProtectionText(t, a)
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted {
		t.Fatal(ans)
	}
	installProtection(t, b, dp.RequiredFresh)
	if v := b.validateInbound("a", e, w.Envelope); v.reason != "protected_required" {
		t.Fatal(v)
	}
	if ans := b.acceptInbound("a", w, pathPushedByPeer); ans.Reason != "protected_required" {
		t.Fatal(ans)
	}
	if r, ok := b.st.GetIn("a", e.MsgID); !ok || r.AttemptsSeen != 1 || r.Answer.Status != store.AnswerAccepted {
		t.Fatal("changed original acceptance")
	}
	if v := b.validateInboundPath("a", e, w.Envelope, inboundPath("unknown")); v.reason != "protection_invalid" || v.kind != "msg.text" {
		t.Fatal(v)
	}
}

func TestProtectionConflictingCachedEnvelope(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	e, w := signedProtectionText(t, a)
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted {
		t.Fatal(ans)
	}
	installProtection(t, b, dp.RequiredFresh)
	conflict := *e
	conflict.ToAgent = "another"
	raw, err := envelope.Sign(&conflict, a.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	cw := envelope.Wrapper{Attempt: 2, SentAt: ids.Now(), Envelope: raw}
	if ans := b.acceptInbound("a", cw, pathPushedByPeer); ans.Status != store.AnswerRejected || ans.Reason != errConflictingEnvelope.Error() || len(ans.Receipt) != 0 {
		t.Fatalf("conflicting cached offer: %+v", ans)
	}
	r, ok := b.st.GetIn("a", e.MsgID)
	if !ok || r.AttemptsSeen != 1 || r.Answer.Status != store.AnswerAccepted || !bytes.Equal(r.Envelope, w.Envelope) {
		t.Fatalf("conflict changed cached row: %+v", r)
	}
}

func TestProtectionRedeliveryAfterRestart(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	e, w := signedProtectionText(t, a)
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted {
		t.Fatal(ans)
	}
	fresh, err := store.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.st = fresh
	if ans := b.acceptInbound("a", w, pathPushedByPeer); ans.Status != store.AnswerAccepted || ans.Reason != "" {
		t.Fatalf("unchanged redelivery after restart: %+v", ans)
	}
	installProtection(t, b, dp.RequiredFresh)
	fresh, err = store.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.st = fresh
	if ans := b.acceptInbound("a", w, pathPushedByPeer); ans.Status != store.AnswerRejected || ans.Reason != "protected_required" {
		t.Fatalf("newly enforced redelivery after restart: %+v", ans)
	}
	r, ok := b.st.GetIn("a", e.MsgID)
	if !ok || r.Answer.Status != store.AnswerAccepted || r.AttemptsSeen != 2 {
		t.Fatalf("new policy changed cached row: %+v", r)
	}
}
