package publicgateway

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

type recordingSink struct {
	calls  []Submission
	result SubmissionResult
	err    error
}

func (s *recordingSink) Submit(_ context.Context, sub Submission) (SubmissionResult, error) {
	s.calls = append(s.calls, sub)
	return s.result, s.err
}

func (s *recordingSink) PreflightSubmission(_ context.Context, _ Submission) (SubmissionDisposition, error) {
	d, ok := s.result.effectiveDisposition()
	if !ok {
		return "", nil
	}
	return d, nil
}

func testRoster(pinned string) RosterSnapshot {
	node := RosterNode{Agents: []string{"gateway"}}
	if pinned != "" {
		node.AgentKeys = map[string]string{"gateway": pinned}
	}
	return RosterSnapshot{
		LocalNode: "local-node",
		Nodes: map[string]RosterNode{
			"local-node": node,
			"peer-a":     {Agents: []string{"worker"}},
		},
	}
}

func textEnvelopeForTest(t *testing.T, now time.Time, text string) *envelope.Envelope {
	t.Helper()
	rcpt, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := envelope.Seal([]byte(text), GatewayTextContentType, rcpt.PublicKey(),
		identity.Fingerprint(rcpt.PublicKey().Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	return &envelope.Envelope{
		V: envelope.Version, MsgID: ids.UUIDv7(), From: "local-node", FromAgent: "gateway",
		To: "peer-a", ToAgent: "worker", Kind: envelope.KindText, CreatedAt: ids.Format(now),
		Deadline: ids.Format(now.Add(time.Minute)), RosterSeq: 1,
		Payload: payload, PayloadHash: envelope.PayloadHash([]byte(text)),
	}
}

func TestGatewayIdentityLoadAndSign(t *testing.T) {
	dir := t.TempDir()
	if _, err := identity.Init(dir, "local-node"); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.CreateAgentKey(dir, "local-node", "gateway"); err != nil {
		t.Fatal(err)
	}
	key, err := identity.LoadAgentKey(dir, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	gatewayPub, err := identity.ParseSignKey(identity.SignKeyString(key.Sign.Public().(ed25519Public)))
	if err != nil {
		t.Fatal(err)
	}
	roster := testRoster(identity.SignKeyString(gatewayPub))
	gid, err := LoadGatewayIdentity(dir, "local-node", "gateway", roster)
	if err != nil {
		t.Fatalf("load dedicated identity: %v", err)
	}
	if gid.Agent() != "gateway" || gid.NodeID() != "local-node" || gid.KeyID() != key.KeyID() {
		t.Fatalf("identity metadata = %s %s %s", gid.Agent(), gid.NodeID(), gid.KeyID())
	}
	if string(gid.PublicKey()) != string(gatewayPub) {
		t.Fatal("public key mismatch")
	}
	now := time.Now().UTC()
	env := textEnvelopeForTest(t, now, "hello")
	raw, err := gid.SignEnvelope(env)
	if err != nil {
		t.Fatalf("sign envelope: %v", err)
	}
	parsed, err := envelope.VerifyRaw(raw, gatewayPub)
	if err != nil {
		t.Fatalf("verify with agent key: %v", err)
	}
	if parsed.FromAgent != "gateway" || parsed.From != "local-node" || parsed.KeyID != key.KeyID() {
		t.Fatalf("signed envelope identity = %+v", parsed)
	}
	if _, err := envelope.VerifyRaw(raw, key.Sign.Public().(ed25519Public)); err != nil {
		t.Fatal(err)
	}
	// A different host/other key cannot verify the gateway agent signature.
	otherPub, _, err := generateEd25519ForTest()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := envelope.VerifyRaw(raw, otherPub); err == nil {
		t.Fatal("envelope verified with an unrelated key")
	}
}

type ed25519Public = ed25519.PublicKey

func TestGatewayIdentityRefusesWrongEnvelopeAndMissingKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := identity.Init(dir, "local-node"); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.CreateAgentKey(dir, "local-node", "gateway"); err != nil {
		t.Fatal(err)
	}
	roster := testRoster("")
	gid, err := LoadGatewayIdentity(dir, "local-node", "gateway", roster)
	if err != nil {
		t.Fatal(err)
	}
	newEnvelope := func() *envelope.Envelope {
		now := time.Now().UTC()
		return textEnvelopeForTest(t, now, "hello")
	}
	bad := []struct {
		name   string
		mutate func(*envelope.Envelope)
	}{
		{"nil envelope", nil},
		{"operator from agent", func(e *envelope.Envelope) { e.FromAgent = "operator" }},
		{"other from agent", func(e *envelope.Envelope) { e.FromAgent = "worker" }},
		{"empty from agent", func(e *envelope.Envelope) { e.FromAgent = "" }},
		{"other node from", func(e *envelope.Envelope) { e.From = "peer-a" }},
		{"wrong kind", func(e *envelope.Envelope) { e.Kind = envelope.KindTask }},
		{"delegation", func(e *envelope.Envelope) { e.Delegation = "d" }},
		{"correlation", func(e *envelope.Envelope) { e.CorrelationID = "c" }},
		{"in reply to", func(e *envelope.Envelope) { e.InReplyTo = ids.UUIDv7() }},
		{"payload refs", func(e *envelope.Envelope) {
			e.PayloadRefs = []envelope.BlobRef{{Hash: "sha256:" + strings.Repeat("a", 64)}}
		}},
		{"nil payload", func(e *envelope.Envelope) { e.Payload = nil }},
		{"wrong payload encryption", func(e *envelope.Envelope) { e.Payload.Enc = "other" }},
		{"non-text payload content type", func(e *envelope.Envelope) { e.Payload.ContentType = "application/octet-stream" }},
		{"unknown payload content type", func(e *envelope.Envelope) { e.Payload.ContentType = "text/plain" }},
		{"malformed payload ciphertext", func(e *envelope.Envelope) { e.Payload.CT = "opaque" }},
		{"payload size mismatch", func(e *envelope.Envelope) { e.Payload.Size++ }},
		{"empty payload hash", func(e *envelope.Envelope) { e.PayloadHash = "" }},
		{"uppercase payload hash", func(e *envelope.Envelope) { e.PayloadHash = "sha256:" + strings.Repeat("A", 64) }},
		{"short payload hash", func(e *envelope.Envelope) { e.PayloadHash = "sha256:abcd" }},
		{"empty payload recipient key", func(e *envelope.Envelope) { e.Payload.RcptKey = "" }},
		{"invalid destination", func(e *envelope.Envelope) { e.To = "Bad Node" }},
		{"local destination", func(e *envelope.Envelope) { e.To = "local-node" }},
		{"operator destination agent", func(e *envelope.Envelope) { e.ToAgent = "operator" }},
		{"arbitrary key id", func(e *envelope.Envelope) { e.KeyID = "sha256:" + strings.Repeat("0", 32) }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mutate == nil {
				if raw, err := gid.SignEnvelope(nil); err == nil || raw != nil {
					t.Fatalf("signed nil envelope: %s", raw)
				}
				return
			}
			e := newEnvelope()
			tc.mutate(e)
			if raw, err := gid.SignEnvelope(e); err == nil || raw != nil {
				t.Fatalf("signed refused envelope: %s", raw)
			}
			if e.Sig != "" {
				t.Fatal("refused envelope was mutated with a signature")
			}
		})
	}
	// Load config/identity refusals.
	for _, tc := range []struct {
		name      string
		nodeID    string
		agent     string
		roster    RosterSnapshot
		wantError bool
	}{
		{"operator agent", "local-node", "operator", roster, true},
		{"empty agent", "local-node", "", roster, true},
		{"not assigned", "local-node", "other", roster, true},
		{"wrong node", "peer-a", "gateway", roster, true},
		{"roster local mismatch", "local-node", "gateway", RosterSnapshot{LocalNode: "peer-a", Nodes: roster.Nodes}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadGatewayIdentity(dir, tc.nodeID, tc.agent, tc.roster); (err != nil) != tc.wantError {
				t.Fatalf("LoadGatewayIdentity = %v, want error %v", err, tc.wantError)
			}
		})
	}
	// Pinned key mismatch fails closed; matching pin succeeds.
	otherPub, _, err := generateEd25519ForTest()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGatewayIdentity(dir, "local-node", "gateway", testRoster(identity.SignKeyString(otherPub))); !errors.Is(err, ErrGatewayIdentity) {
		t.Fatalf("pinned mismatch = %v", err)
	}
	// Removing the agent key must not fall back to the host key that exists here.
	key, err := identity.LoadAgentKey(dir, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGatewayIdentity(dir, "local-node", "gateway", testRoster(identity.SignKeyString(key.Sign.Public().(ed25519Public)))); err != nil {
		t.Fatalf("matching pin refused: %v", err)
	}
	if _, err := os.Stat(identity.AgentKeyPath(dir, "gateway")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "keys", "node.ed25519")); err != nil {
		t.Fatal("host key was not present for the no-fallback test")
	}
	if err := os.Remove(identity.AgentKeyPath(dir, "gateway")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGatewayIdentity(dir, "local-node", "gateway", roster); !errors.Is(err, ErrGatewayIdentity) {
		t.Fatalf("missing agent key fell back: %v", err)
	}
	if identity.HasAgentKey(dir, "gateway") {
		t.Fatal("test did not remove the agent key")
	}
}

// generateEd25519ForTest avoids test-only policy in the production identity package.
func generateEd25519ForTest() (ed25519Public, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

func TestSubmissionCapabilityNarrowSuccess(t *testing.T) {
	f := newAuthzFixture(t)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
	cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello", f.now.Add(30*time.Second).Format(timestampLayout), "11111111-1111-4111-8111-111111111111", "ctx-1"))
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	result, apiErr := cap.Submit(context.Background(), decision)
	if apiErr != nil {
		t.Fatalf("submit: %v (%s)", apiErr, apiErr.Reason)
	}
	if result.NativeMessageID != "01890f5c-1a2b-7c3d-9e4f-0123456789ab" {
		t.Fatalf("result = %+v", result)
	}
	if len(sink.calls) != 1 {
		t.Fatalf("sink calls = %d, want 1", len(sink.calls))
	}
	sub := sink.calls[0]
	if !sub.Verified() || sub.FromAgent() != "gateway" || sub.GatewayAgent != "gateway" {
		t.Fatalf("submission identity = %+v", sub)
	}
	if sub.CallerPrincipal != "gateway-caller:c1" || sub.CallerKeyID != "k1" {
		t.Fatalf("submission caller = %+v", sub)
	}
	if sub.Destination != (Destination{Node: "peer-a", Agent: "worker"}) || sub.Kind != GatewayMessageKind ||
		sub.ContentType != GatewayTextContentType || sub.Text != "hello" || sub.PayloadBytes != 5 {
		t.Fatalf("submission payload = %+v", sub)
	}
	if sub.ContextID != "ctx-1" || !sub.HasContextID || sub.MessageID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("submission message = %+v", sub)
	}
	if sub.IdempotencyKey != DeriveIdempotencyKey(f.cfg.GatewayID, sub.CallerPrincipal, sub.MessageID) {
		t.Fatalf("idempotency = %q", sub.IdempotencyKey)
	}
	if sub.DeadlineSeconds != 30 || sub.Deadline != f.now.Add(30*time.Second) {
		t.Fatalf("deadline = %d %v", sub.DeadlineSeconds, sub.Deadline)
	}
	if sub.RegistryRevision != 1 {
		t.Fatalf("revision = %d", sub.RegistryRevision)
	}
}

func TestSubmissionCapabilityDerivesRemainingDeadlineAtSubmit(t *testing.T) {
	t.Run("conservative remaining whole seconds", func(t *testing.T) {
		f := newAuthzFixture(t)
		gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
		if err != nil {
			t.Fatal(err)
		}
		sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
		cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
		if err != nil {
			t.Fatal(err)
		}
		decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello",
			f.now.Add(3*time.Second).Format(timestampLayout), "", ""))
		if apiErr != nil {
			t.Fatal(apiErr)
		}
		if decision.DeadlineSeconds != 3 {
			t.Fatalf("authorized deadline seconds = %d, want 3", decision.DeadlineSeconds)
		}
		f.now = f.now.Add(1400 * time.Millisecond)
		if _, apiErr := cap.Submit(context.Background(), decision); apiErr != nil {
			t.Fatalf("submit: %v (%s)", apiErr, apiErr.Reason)
		}
		if len(sink.calls) != 1 {
			t.Fatalf("sink calls = %d, want 1", len(sink.calls))
		}
		sub := sink.calls[0]
		if sub.DeadlineSeconds != 1 || sub.Deadline != decision.Deadline {
			t.Fatalf("submission deadline = %d %v, want remaining 1s and original deadline %v",
				sub.DeadlineSeconds, sub.Deadline, decision.Deadline)
		}
	})
	t.Run("expired before submission is refused", func(t *testing.T) {
		f := newAuthzFixture(t)
		gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
		if err != nil {
			t.Fatal(err)
		}
		sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
		cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
		if err != nil {
			t.Fatal(err)
		}
		decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello",
			f.now.Add(3*time.Second).Format(timestampLayout), "", ""))
		if apiErr != nil {
			t.Fatal(apiErr)
		}
		f.now = f.now.Add(3 * time.Second)
		if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 400 || apiErr.Reason != "invalid_deadline" {
			t.Fatalf("expired submission = %v", apiErr)
		}
		if len(sink.calls) != 0 {
			t.Fatalf("sink called %d times for expired decision", len(sink.calls))
		}
	})
}

func TestSubmissionCapabilityRevalidatesPolicyBeforeSink(t *testing.T) {
	setup := func(t *testing.T) (*authzFixture, *GatewayIdentity, *recordingSink, *SubmissionCapability) {
		t.Helper()
		f := newAuthzFixture(t)
		gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
		if err != nil {
			t.Fatal(err)
		}
		sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
		cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
		if err != nil {
			t.Fatal(err)
		}
		return f, gid, sink, cap
	}
	authorize := func(t *testing.T, f *authzFixture, peer string) *AuthorizationDecision {
		t.Helper()
		decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, peer, "hello",
			f.now.Add(30*time.Second).Format(timestampLayout), "", ""))
		if apiErr != nil {
			t.Fatal(apiErr)
		}
		return decision
	}
	t.Run("roster-valid non-allowlisted destination", func(t *testing.T) {
		f, _, sink, cap := setup(t)
		decision := authorize(t, f, "peer-a/worker")
		decision.Destination = Destination{Node: "peer-b", Agent: "worker"}
		if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 403 || apiErr.Reason != "destination_denied" {
			t.Fatalf("non-allowlisted destination = %v", apiErr)
		}
		if len(sink.calls) != 0 {
			t.Fatal("sink called for non-allowlisted destination")
		}
	})
	t.Run("caller disabled after authorization", func(t *testing.T) {
		f, _, sink, cap := setup(t)
		decision := authorize(t, f, "peer-a/worker")
		f.doc.Revision++
		f.doc.Callers[0].Enabled = false
		f.rewrite()
		if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 401 || apiErr.Reason != "caller_inactive" {
			t.Fatalf("disabled caller = %v", apiErr)
		}
		if len(sink.calls) != 0 {
			t.Fatal("sink called for disabled caller")
		}
	})
	t.Run("caller key revoked after authorization", func(t *testing.T) {
		f, _, sink, cap := setup(t)
		decision := authorize(t, f, "peer-a/worker")
		f.doc.Revision++
		f.doc.Callers[0].Keys[0].Revoked = true
		f.rewrite()
		if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 401 || apiErr.Reason != "caller_inactive" {
			t.Fatalf("revoked caller key = %v", apiErr)
		}
		if len(sink.calls) != 0 {
			t.Fatal("sink called for revoked caller key")
		}
	})
	t.Run("caller key expired after authorization", func(t *testing.T) {
		f, _, sink, cap := setup(t)
		decision := authorize(t, f, "peer-a/worker")
		f.doc.Revision++
		f.doc.Callers[0].Keys[0].NotAfter = f.now.Add(2 * time.Second).Format(timestampLayout)
		f.rewrite()
		f.now = f.now.Add(3 * time.Second)
		if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 401 || apiErr.Reason != "caller_inactive" {
			t.Fatalf("expired caller key = %v", apiErr)
		}
		if len(sink.calls) != 0 {
			t.Fatal("sink called for expired caller key")
		}
	})
	t.Run("destination removed after authorization", func(t *testing.T) {
		f, _, sink, cap := setup(t)
		decision := authorize(t, f, "peer-a/worker")
		f.doc.Revision++
		f.doc.Callers[0].AllowedDestinations = []Destination{{Node: "peer-root"}}
		f.doc.Callers[0].DefaultDestination = &Destination{Node: "peer-root"}
		f.rewrite()
		if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 403 || apiErr.Reason != "destination_denied" {
			t.Fatalf("removed destination = %v", apiErr)
		}
		if len(sink.calls) != 0 {
			t.Fatal("sink called after destination removal")
		}
	})
	t.Run("default destination changed after authorization", func(t *testing.T) {
		f, _, sink, cap := setup(t)
		decision := authorize(t, f, "")
		if decision.Rule != "default_allowlist" {
			t.Fatalf("decision rule = %q", decision.Rule)
		}
		f.doc.Revision++
		f.doc.Callers[0].DefaultDestination = &Destination{Node: "peer-root"}
		f.rewrite()
		if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 403 || apiErr.Reason != "destination_denied" {
			t.Fatalf("changed default destination = %v", apiErr)
		}
		if len(sink.calls) != 0 {
			t.Fatal("sink called after default destination change")
		}
	})
	t.Run("gateway key pin changed after construction", func(t *testing.T) {
		f := newAuthzFixture(t)
		gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
		if err != nil {
			t.Fatal(err)
		}
		roster := testRoster(identity.SignKeyString(gid.PublicKey()))
		sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
		cap, err := NewSubmissionCapability(f.cfg, gid, roster, f.reg, sink, func() time.Time { return f.now })
		if err != nil {
			t.Fatal(err)
		}
		decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello",
			f.now.Add(30*time.Second).Format(timestampLayout), "", ""))
		if apiErr != nil {
			t.Fatal(apiErr)
		}
		otherPub, _, err := generateEd25519ForTest()
		if err != nil {
			t.Fatal(err)
		}
		node := roster.Nodes["local-node"]
		node.AgentKeys["gateway"] = identity.SignKeyString(otherPub)
		roster.Nodes["local-node"] = node
		if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 503 || apiErr.Reason != "gateway_identity_invalid" {
			t.Fatalf("changed gateway key pin = %v", apiErr)
		}
		if len(sink.calls) != 0 {
			t.Fatal("sink called after gateway key pin mismatch")
		}
	})
}

func TestSubmissionCapabilityRejectsReservedAndMutatedPrincipals(t *testing.T) {
	reserved := []string{
		"operator",
		"human:alice",
		"agent:local-node/gateway",
		"gateway-caller:",
		"gateway-caller:c1\n",
		"gateway-caller:c1\r",
		"gateway-caller:c1\t",
		"gateway-caller:c1 space",
		"gateway-caller:C1",
	}
	f := newAuthzFixture(t)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	baseDecision := func(t *testing.T) *AuthorizationDecision {
		t.Helper()
		decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello",
			f.now.Add(30*time.Second).Format(timestampLayout), "", ""))
		if apiErr != nil {
			t.Fatal(apiErr)
		}
		return decision
	}
	for _, principal := range reserved {
		t.Run("decision mutation "+principal, func(t *testing.T) {
			sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
			cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
			if err != nil {
				t.Fatal(err)
			}
			decision := baseDecision(t)
			decision.CallerPrincipal = principal
			if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 403 || apiErr.Reason != "authorization_required" {
				t.Fatalf("mutated principal = %v", apiErr)
			}
			if len(sink.calls) != 0 {
				t.Fatal("sink called for mutated principal")
			}
		})
	}
	t.Run("valid different caller principal mutated", func(t *testing.T) {
		sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
		cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
		if err != nil {
			t.Fatal(err)
		}
		decision := baseDecision(t)
		decision.CallerPrincipal = "gateway-caller:c2"
		if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 401 || apiErr.Reason != "caller_inactive" {
			t.Fatalf("mutated valid principal = %v", apiErr)
		}
		if len(sink.calls) != 0 {
			t.Fatal("sink called for mutated caller principal")
		}
	})
	for _, principal := range reserved {
		t.Run("caller source reserved "+principal, func(t *testing.T) {
			sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
			source := callerSourceFunc(func(keyID string, now time.Time) (Caller, error) {
				c, err := f.reg.ActiveCaller(keyID, now)
				if err != nil {
					return Caller{}, err
				}
				c.Principal = principal
				return c, nil
			})
			cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, source, sink, func() time.Time { return f.now })
			if err != nil {
				t.Fatal(err)
			}
			decision := baseDecision(t)
			if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 401 || apiErr.Reason != "caller_inactive" {
				t.Fatalf("reserved source principal = %v", apiErr)
			}
			if len(sink.calls) != 0 {
				t.Fatal("sink called for reserved source principal")
			}
		})
	}
}

func TestSubmissionCapabilityRechecksContextImmediatelyBeforeSink(t *testing.T) {
	f := newAuthzFixture(t)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello",
		f.now.Add(30*time.Second).Format(timestampLayout), "", ""))
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	source := callerSourceFunc(func(keyID string, now time.Time) (Caller, error) {
		cancel()
		return f.reg.ActiveCaller(keyID, now)
	})
	cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, source, sink, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	if _, apiErr := cap.Submit(ctx, decision); apiErr == nil || apiErr.Status != 503 || apiErr.Reason != "request_cancelled" {
		t.Fatalf("canceled context before sink = %v", apiErr)
	}
	if len(sink.calls) != 0 {
		t.Fatal("sink called after context cancellation")
	}
}

func TestSubmissionCapabilityRejectsBeforeSink(t *testing.T) {
	f := newAuthzFixture(t)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	baseDecision := func(t *testing.T) *AuthorizationDecision {
		t.Helper()
		decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello", f.now.Add(30*time.Second).Format(timestampLayout), "11111111-1111-4111-8111-111111111111", ""))
		if apiErr != nil {
			t.Fatal(apiErr)
		}
		return decision
	}
	tests := []struct {
		name     string
		decision func(t *testing.T) *AuthorizationDecision
		ctx      func() context.Context
		status   int
		reason   string
	}{
		{"nil decision", func(*testing.T) *AuthorizationDecision { return nil }, nil, 403, "authorization_required"},
		{"forged authorized marker", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.authorized = false
			return d
		}, nil, 403, "authorization_required"},
		{"other gateway agent", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.GatewayAgent = "other"
			return d
		}, nil, 403, "gateway_identity_mismatch"},
		{"operator gateway agent", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.GatewayAgent = "operator"
			return d
		}, nil, 403, "gateway_identity_mismatch"},
		{"empty principal", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.CallerPrincipal = ""
			return d
		}, nil, 403, "authorization_required"},
		{"control principal", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.CallerPrincipal = "gateway-caller:c1\x00"
			return d
		}, nil, 403, "authorization_required"},
		{"zero revision", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.RegistryRevision = 0
			return d
		}, nil, 403, "authorization_required"},
		{"destination local node", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.Destination = Destination{Node: "local-node"}
			return d
		}, nil, 403, "destination_denied"},
		{"destination unknown node", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.Destination = Destination{Node: "ghost-node"}
			return d
		}, nil, 403, "destination_denied"},
		{"destination unknown agent", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.Destination = Destination{Node: "peer-a", Agent: "ghost"}
			return d
		}, nil, 403, "destination_denied"},
		{"destination operator agent", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.Destination = Destination{Node: "peer-a", Agent: "operator"}
			return d
		}, nil, 403, "destination_denied"},
		{"wrong operation", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.Operation = "tasks/get"
			return d
		}, nil, 403, "operation_denied"},
		{"wrong kind", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.Kind = "msg.task"
			return d
		}, nil, 403, "operation_denied"},
		{"wrong content type", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.ContentType = "application/octet-stream"
			return d
		}, nil, 403, "operation_denied"},
		{"empty text", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.Text = ""
			d.PayloadBytes = 0
			return d
		}, nil, 400, "invalid_text"},
		{"nul text", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.Text = "a\x00b"
			d.PayloadBytes = 3
			return d
		}, nil, 400, "invalid_text"},
		{"payload byte mismatch", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.PayloadBytes = 99
			return d
		}, nil, 400, "invalid_text"},
		{"invalid context", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.HasContextID = true
			d.ContextID = "bad context"
			return d
		}, nil, 400, "invalid_context_id"},
		{"context set without flag", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.HasContextID = false
			d.ContextID = "ctx"
			return d
		}, nil, 400, "invalid_context_id"},
		{"invalid message id", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.MessageID = "not-a-uuid"
			return d
		}, nil, 400, "invalid_idempotency_key"},
		{"idempotency mismatch", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.IdempotencyKey = "gateway-idem-v1:caller-chosen"
			return d
		}, nil, 400, "invalid_idempotency_key"},
		{"idempotency without message id", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.MessageID = ""
			return d
		}, nil, 400, "invalid_idempotency_key"},
		{"zero validated time", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.ValidatedAt = time.Time{}
			return d
		}, nil, 400, "invalid_deadline"},
		{"zero deadline", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.Deadline = time.Time{}
			return d
		}, nil, 400, "invalid_deadline"},
		{"deadline seconds zero", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.DeadlineSeconds = 0
			return d
		}, nil, 400, "invalid_deadline"},
		{"deadline seconds extended", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.DeadlineSeconds++
			return d
		}, nil, 400, "invalid_deadline"},
		{"deadline seconds over max", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.DeadlineSeconds = 999999
			return d
		}, nil, 400, "invalid_deadline"},
		{"deadline before validated time", func(t *testing.T) *AuthorizationDecision {
			d := baseDecision(t)
			d.Deadline = d.ValidatedAt.Add(-time.Second)
			d.DeadlineSeconds = 1
			return d
		}, nil, 400, "invalid_deadline"},
		{"canceled context", func(t *testing.T) *AuthorizationDecision { return baseDecision(t) }, func() context.Context {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx
		}, 503, "request_cancelled"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
			cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if tc.ctx != nil {
				ctx = tc.ctx()
			}
			decision := tc.decision(t)
			result, apiErr := cap.Submit(ctx, decision)
			if apiErr == nil || result.NativeMessageID != "" {
				t.Fatalf("submission accepted: result=%+v err=%v", result, apiErr)
			}
			if apiErr.Status != tc.status || apiErr.Reason != tc.reason {
				t.Fatalf("error = %+v; want status %d reason %s", apiErr, tc.status, tc.reason)
			}
			if apiErr.Message != apiErrorSpecs[apiErr.Code].message {
				t.Fatalf("message not fixed: %q", apiErr.Message)
			}
			if len(sink.calls) != 0 {
				t.Fatalf("sink called %d times on refusal", len(sink.calls))
			}
		})
	}
	// A large text is refused before the sink too.
	sink := &recordingSink{}
	cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	d := baseDecision(t)
	d.Text = strings.Repeat("a", f.cfg.Limits.MaxTextBytes+1)
	d.PayloadBytes = len(d.Text)
	if _, apiErr := cap.Submit(context.Background(), d); apiErr == nil || apiErr.Status != 413 || apiErr.Reason != "text_too_large" {
		t.Fatalf("oversized text = %v", apiErr)
	}
	if len(sink.calls) != 0 {
		t.Fatal("sink called for oversized text")
	}
}

func TestSubmissionCapabilitySanitizesSinkErrors(t *testing.T) {
	f := newAuthzFixture(t)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello", f.now.Add(30*time.Second).Format(timestampLayout), "", ""))
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	const secret = "native-secret-detail-/internal/path"
	tests := []struct {
		name       string
		sinkErr    error
		sinkResult SubmissionResult
		status     int
		code       string
		reason     string
	}{
		{"generic native refusal", errors.New(secret), SubmissionResult{}, 409, ErrorCodeConflict, "native_refused"},
		{"wrapped conflict", fmt.Errorf("%w: %s", ErrSubmissionConflict, secret), SubmissionResult{}, 409, ErrorCodeConflict, "native_conflict"},
		{"unavailable", fmt.Errorf("%w: %s", ErrSubmissionUnavailable, secret), SubmissionResult{}, 503, ErrorCodeUnavailable, "native_unavailable"},
		{"context deadline", context.DeadlineExceeded, SubmissionResult{}, 503, ErrorCodeUnavailable, "native_unavailable"},
		{"empty native id", nil, SubmissionResult{NativeMessageID: ""}, 503, ErrorCodeUnavailable, "invalid_native_result"},
		{"invalid native id", nil, SubmissionResult{NativeMessageID: "bad id " + secret}, 503, ErrorCodeUnavailable, "invalid_native_result"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{result: tc.sinkResult, err: tc.sinkErr}
			cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
			if err != nil {
				t.Fatal(err)
			}
			result, apiErr := cap.Submit(context.Background(), decision)
			if apiErr == nil || result.NativeMessageID != "" {
				t.Fatalf("sink failure accepted: %+v, %v", result, apiErr)
			}
			if apiErr.Status != tc.status || apiErr.Code != tc.code || apiErr.Reason != tc.reason {
				t.Fatalf("error = %+v; want status %d code %s reason %s", apiErr, tc.status, tc.code, tc.reason)
			}
			if strings.Contains(apiErr.Error(), secret) || strings.Contains(apiErr.Message, secret) || strings.Contains(apiErr.Reason, secret) {
				t.Fatalf("native error leaked: %+v", apiErr)
			}
			if len(sink.calls) != 1 {
				t.Fatalf("sink calls = %d, want 1", len(sink.calls))
			}
		})
	}
}

func TestNewSubmissionCapabilityRejectsInvalidSetup(t *testing.T) {
	f := newAuthzFixture(t)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	noAgent := testRoster("")
	nn := noAgent.Nodes["local-node"]
	nn.Agents = []string{"other"}
	noAgent.Nodes["local-node"] = nn
	sink := &recordingSink{}
	badCfg := f.cfg
	badCfg.GatewayAgent = "operator"
	if cap, err := NewSubmissionCapability(badCfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now }); err == nil || cap != nil {
		t.Fatalf("accepted operator gateway agent: %v", err)
	}
	if cap, err := NewSubmissionCapability(f.cfg, nil, f.roster, f.reg, sink, func() time.Time { return f.now }); err == nil || cap != nil {
		t.Fatalf("accepted nil identity: %v", err)
	}
	if cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, nil, func() time.Time { return f.now }); err == nil || cap != nil {
		t.Fatalf("accepted nil sink: %v", err)
	}
	if cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, nil, sink, func() time.Time { return f.now }); err == nil || cap != nil {
		t.Fatalf("accepted nil caller source: %v", err)
	}
	if cap, err := NewSubmissionCapability(f.cfg, gid, noAgent, f.reg, sink, func() time.Time { return f.now }); err == nil || cap != nil {
		t.Fatalf("accepted identity not on roster: %v", err)
	}
	if got := (&SubmissionCapability{}).identityValid(); got {
		t.Fatal("zero capability reported a valid identity")
	}
	if decision, apiErr := (&SubmissionCapability{}).Submit(context.Background(), nil); decision.NativeMessageID != "" || apiErr == nil || apiErr.Status != 503 {
		t.Fatalf("zero capability Submit = %+v, %v", decision, apiErr)
	}
}

func TestGatewayAgentSigningNotHostKey(t *testing.T) {
	// A host key exists in this directory. The gateway signer must still use
	// only the dedicated agent key and must refuse when that key is missing.
	dir := t.TempDir()
	if _, err := identity.Init(dir, "local-node"); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.CreateAgentKey(dir, "local-node", "gateway"); err != nil {
		t.Fatal(err)
	}
	identityKey, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := LoadGatewayIdentity(dir, "local-node", "gateway", testRoster(""))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	env := textEnvelopeForTest(t, now, "text")
	env.ToAgent = ""
	raw, err := gid.SignEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := envelope.VerifyRaw(raw, identityKey.Sign.Public().(ed25519Public)); err == nil {
		t.Fatal("gateway envelope verified with the host key")
	}
	if _, err := os.Stat(identity.AgentKeyPath(dir, "gateway")); err != nil {
		t.Fatal(err)
	}
}
