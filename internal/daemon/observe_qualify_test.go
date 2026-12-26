package daemon

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	capk "github.com/mmini-bot/a2a/internal/delegationcapability"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpath"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

func installProtectionState(t *testing.T, b *reachNode, def dp.State, rules ...dp.Rule) {
	t.Helper()
	key := b.keys.Sign
	raw, err := dp.Sign(&dp.Change{
		V: 1, Type: dp.ChangeType, Domain: "example", ReceiverNode: b.cfg.NodeID, Revision: 1,
		PrevDigest: dp.GenesisDigest, DefaultState: def, Rules: append([]dp.Rule{}, rules...),
		IssuedAt: ids.Now(), KeyID: identity.Fingerprint(key.Public().(ed25519.PublicKey)),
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

func protectionMessage(t *testing.T, a *reachNode, kind envelope.Kind, fromAgent, toAgent, payload string) (*envelope.Envelope, envelope.Wrapper) {
	t.Helper()
	e, raw, err := a.makeEnvelope("b", kind, []byte(payload), "text/plain", envOpts{
		FromAgent: fromAgent, ToAgent: toAgent, Deadline: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return e, envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: raw}
}

func TestObservationExplicitOptInAndSelectedOperation(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	var logs bytes.Buffer
	b.log = slog.New(slog.NewTextHandler(&logs, nil))

	// Default configuration: no protection snapshot is loaded and no
	// observation diagnostics are recorded.
	if b.cfg.ProtectionEnabled || b.protection != nil {
		t.Fatal("protection unexpectedly enabled by default")
	}
	e, w := protectionMessage(t, a, envelope.KindText, "operator", "worker", "private-secret")
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted || ans.Reason != "" {
		t.Fatalf("default admission: %+v", ans)
	}
	if _, ok := b.st.GetIn("a", e.MsgID); !ok {
		t.Fatal("ordinary message was not stored before opt-in")
	}
	if strings.Contains(logs.String(), "protected observation") {
		t.Fatalf("observation logged before opt-in: %s", logs.String())
	}

	// Explicit signed opt-in for one operation and agent pair only.
	installProtectionState(t, b, dp.Disabled, dp.Rule{
		Operation: "send.text", MessageKind: "msg.text", RepresentedAgent: "operator", DestinationAgent: "worker", State: dp.Observe,
	})
	state, err := b.protection.selector.Load().Resolve("send.text", "msg.text", "operator", "worker")
	if err != nil || state != dp.Observe || !dp.IsObservation(state) || dp.IsEnforced(state) ||
		dp.ClaimsEnforcement(state) || dp.AllowsProtectedOnly(state) {
		t.Fatalf("selected observation state: %q %v", state, err)
	}
	for _, tuple := range [][4]string{
		{"send.text", "msg.text", "operator", "carol"},
		{"send.task", "msg.task", "operator", "worker"},
		{"send.reply", "msg.reply", "operator", "worker"},
	} {
		state, err := b.protection.selector.Load().Resolve(tuple[0], tuple[1], tuple[2], tuple[3])
		if err != nil || state != dp.Disabled {
			t.Fatalf("unselected tuple %v: %q %v", tuple, state, err)
		}
	}

	logs.Reset()
	e, w = protectionMessage(t, a, envelope.KindText, "operator", "worker", "private-secret")
	if ans := b.acceptInbound("a", w, pathPushedByPeer); ans.Status != store.AnswerAccepted || ans.Reason != "" {
		t.Fatalf("observed admission: %+v", ans)
	}
	if _, ok := b.st.GetIn("a", e.MsgID); !ok {
		t.Fatal("observed message was not accepted as ordinary")
	}
	observed := logs.String()
	for _, field := range []string{
		"protected observation", "path=sync-request", "msg_id=" + e.MsgID, "kind=msg.text",
		"state=observe", "operation=send.text", "represented_agent=operator", "destination_agent=worker",
	} {
		if !strings.Contains(observed, field) {
			t.Errorf("missing observation field %q in %s", field, observed)
		}
	}
	for _, term := range []string{"private-secret", e.Payload.CT, e.Sig, "enforced", "protected_only"} {
		if strings.Contains(observed, term) {
			t.Errorf("unsafe or enforcing observation log: %s", observed)
		}
	}

	for _, tc := range []struct {
		name         string
		kind         envelope.Kind
		fromAgent    string
		toAgent      string
		expectStored bool
	}{
		{"unselected destination", envelope.KindText, "operator", "carol", true},
		{"unselected operation", envelope.KindTask, "operator", "worker", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			e, w := protectionMessage(t, a, tc.kind, tc.fromAgent, tc.toAgent, "private-secret")
			if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted || ans.Reason != "" {
				t.Fatalf("unobserved admission: %+v", ans)
			}
			if _, ok := b.st.GetIn("a", e.MsgID); ok != tc.expectStored {
				t.Fatalf("stored = %t", ok)
			}
			if strings.Contains(logs.String(), "protected observation") {
				t.Fatalf("unselected tuple logged observation: %s", logs.String())
			}
		})
	}

	// Observation never admits protected kinds and never claims enforcement.
	decision, err := delegationpath.Evaluate(delegationpath.Request{
		Path: delegationpath.SyncRequest, Selector: b.protection.selector.Load(), ProtectedKind: true,
		OuterKind: string(envelope.KindProtected), Operation: "send.text", MessageKind: "msg.text",
		RepresentedAgent: "operator", DestinationAgent: "worker", SignatureVerified: true,
	})
	if !errors.Is(err, delegationpath.ErrNotEnforced) || decision.ClaimsEnforcement() ||
		decision.Enforced || decision.AllowsProtectedOnly {
		t.Fatalf("observation protected decision: %+v, %v", decision, err)
	}
	logs.Reset()
	protected, offer := protectedOffer(t, a, b)
	if ans := b.acceptInbound("a", offer, pathPushedByPeer); ans.Status != store.AnswerRejected || ans.Reason != "protected_not_enabled" {
		t.Fatalf("protected offer under observation: %+v", ans)
	}
	if _, ok := b.st.GetIn("a", protected.MsgID); ok || receiptRowsFor(b, protected.MsgID) != 0 {
		t.Fatal("protected offer left state under observation")
	}
	if strings.Contains(logs.String(), "protected observation") {
		t.Fatalf("protected offer logged observation: %s", logs.String())
	}
}

func TestProtectionRequiredAcrossEquivalentPaths(t *testing.T) {
	allRules := func(state dp.State) []dp.Rule {
		return []dp.Rule{
			{Operation: "send.text", MessageKind: "msg.text", RepresentedAgent: "operator", DestinationAgent: "worker", State: state},
			{Operation: "send.task", MessageKind: "msg.task", RepresentedAgent: "operator", DestinationAgent: "worker", State: state},
			{Operation: "send.reply", MessageKind: "msg.reply", RepresentedAgent: "operator", DestinationAgent: "worker", State: state},
		}
	}
	textRule := func(state dp.State) []dp.Rule {
		return []dp.Rule{{Operation: "send.text", MessageKind: "msg.text", RepresentedAgent: "operator", DestinationAgent: "worker", State: state}}
	}
	for _, tc := range []struct {
		name     string
		defaults dp.State
		rules    []dp.Rule
		kinds    []envelope.Kind
		status   string
		reason   string
		stored   bool
		observed bool
	}{
		{"disabled", dp.Disabled, nil, []envelope.Kind{envelope.KindText, envelope.KindTask, envelope.KindReply}, store.AnswerAccepted, "", true, false},
		{"observe", dp.Disabled, allRules(dp.Observe), []envelope.Kind{envelope.KindText, envelope.KindTask, envelope.KindReply}, store.AnswerAccepted, "", true, true},
		{"required-fresh", dp.Disabled, allRules(dp.RequiredFresh), []envelope.Kind{envelope.KindText, envelope.KindTask, envelope.KindReply}, store.AnswerRejected, "protected_required", false, false},
		{"required-bounded", dp.Disabled, textRule(dp.RequiredBounded), []envelope.Kind{envelope.KindText}, store.AnswerRejected, "protected_required", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, _, _ := receiptNodes(t)
			var logs bytes.Buffer
			b.log = slog.New(slog.NewTextHandler(&logs, nil))
			installProtectionState(t, b, tc.defaults, tc.rules...)
			for path, wantPath := range map[string]string{
				pathPushedByPeer: "sync-request",
				pathPull:         "sync-response",
				pathHub:          "relay-retrieval",
			} {
				for _, kind := range tc.kinds {
					logs.Reset()
					e, w := protectionMessage(t, a, kind, "operator", "worker", "private-secret")
					ans := b.acceptInbound("a", w, path)
					if ans.Status != tc.status || ans.Reason != tc.reason {
						t.Fatalf("%s/%s/%s: %+v", tc.name, path, kind, ans)
					}
					_, stored := b.st.GetIn("a", e.MsgID)
					if stored != tc.stored {
						t.Fatalf("%s/%s/%s: stored = %t", tc.name, path, kind, stored)
					}
					if !tc.stored && receiptRowsFor(b, e.MsgID) != 0 {
						t.Fatalf("%s/%s/%s: rejected row produced receipt rows", tc.name, path, kind)
					}
					observed := logs.String()
					if strings.Contains(observed, "protected observation") != tc.observed {
						t.Fatalf("%s/%s/%s: observation mismatch: %s", tc.name, path, kind, observed)
					}
					if tc.observed {
						for _, field := range []string{"protected observation", "path=" + wantPath, "kind=" + string(kind), "state=observe"} {
							if !strings.Contains(observed, field) {
								t.Errorf("%s/%s/%s: missing %q in %s", tc.name, path, kind, field, observed)
							}
						}
					}
					if !tc.stored && len(ans.Receipt) == 0 {
						t.Fatalf("%s/%s/%s: rejection without receipt", tc.name, path, kind)
					}
				}
			}
		})
	}
}

func TestCapabilityQualificationRefusesObservationAndDowngrade(t *testing.T) {
	requirement := func(protection, freshness string) capk.Requirement {
		return capk.Requirement{Protection: protection, Freshness: freshness, ProtocolVersion: 1, CredentialVersion: 2}
	}
	heads := func(t *testing.T, b *reachNode) capk.Heads {
		t.Helper()
		pd, err := b.delegationPolicy.Digest()
		if err != nil {
			t.Fatal(err)
		}
		return capk.Heads{RosterSeq: b.delegationPolicy.RosterSeq, RosterDigest: b.delegationPolicy.RosterDigest,
			PolicySeq: b.delegationPolicy.Seq, PolicyDigest: pd}
	}
	qualify := func(t *testing.T, a, b *reachNode, q *dx.CapabilityQuery, want capk.Requirement) (*capk.Acceptance, *dx.Capability, error) {
		t.Helper()
		raw, c, err := a.fetchDelegationCapability(t.Context(), "b", q)
		if err != nil {
			t.Fatal(err)
		}
		acc, err := capk.Qualify(capk.QualifyRequest{
			Trusted:          delegationclock.TrustedTime{Now: time.Now().UTC(), Uncertainty: time.Second},
			Query:            q,
			ResponseRaw:      raw,
			ReceiverKey:      b.keys.Sign.Public().(ed25519.PublicKey),
			ExpectedReceiver: "b", ExpectedRequester: "a",
			Requirement: want, Heads: heads(t, b),
		})
		if err == nil && acc == nil {
			t.Fatal("empty acceptance")
		}
		return acc, c, err
	}
	freshRequirement := requirement("required-fresh", "fresh")
	boundedRequirement := requirement("required-bounded", "bounded")
	for _, tc := range []struct {
		name       string
		state      dp.State
		require    capk.Requirement
		wantErr    error
		wantAccept bool
	}{
		{"fresh accepts fresh", dp.RequiredFresh, freshRequirement, nil, true},
		{"fresh refuses bounded request", dp.RequiredFresh, boundedRequirement, capk.ErrProtectionMismatch, false},
		{"bounded refuses fresh request", dp.RequiredBounded, freshRequirement, capk.ErrProtectionMismatch, false},
		{"bounded accepts bounded", dp.RequiredBounded, boundedRequirement, nil, true},
		{"observe refuses fresh", dp.Observe, freshRequirement, capk.ErrUnprotected, false},
		{"observe refuses bounded", dp.Observe, boundedRequirement, capk.ErrUnprotected, false},
		{"disabled refuses fresh", dp.Disabled, freshRequirement, capk.ErrUnprotected, false},
		{"disabled refuses bounded", dp.Disabled, boundedRequirement, capk.ErrUnprotected, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := capabilityPair(t, func(b *reachNode, _ *http.Server) {
				installProtection(t, b, tc.state)
				installCapabilityPolicy(t, b, nil)
			})
			q := capabilityQuery()
			acc, c, err := qualify(t, a, b, q, tc.require)
			if !errors.Is(err, tc.wantErr) || (acc != nil) != tc.wantAccept {
				t.Fatalf("qualification = %v, %v; want %v accept=%t", acc, err, tc.wantErr, tc.wantAccept)
			}
			if c.Protection != string(tc.state) {
				t.Fatalf("capability protection = %q, want %q", c.Protection, tc.state)
			}
			if !tc.wantAccept {
				return
			}
			cache := capk.NewCache()
			now := delegationclock.TrustedTime{Now: time.Now().UTC(), Uncertainty: time.Second}
			key := heads(t, b)
			if err := cache.Put(acc, now); err != nil {
				t.Fatal(err)
			}
			if hit, ok := cache.Get(q, "b", "a", tc.require, key, now); !ok || hit == nil {
				t.Fatal("qualified capability did not cache")
			}
			other := freshRequirement
			if tc.require.Protection == "required-fresh" {
				other = boundedRequirement
			}
			if hit, ok := cache.Get(q, "b", "a", other, key, now); ok || hit != nil {
				t.Fatal("different protection requirement reused cache entry")
			}
		})
	}
}
