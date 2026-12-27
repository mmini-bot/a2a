package daemon

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"net/http/httptest"
	"net/netip"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/publicgateway"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

type staticCallerSource struct {
	caller publicgateway.Caller
}

func (s staticCallerSource) ActiveCaller(keyID string, now time.Time) (publicgateway.Caller, error) {
	if keyID != s.caller.KeyID {
		return publicgateway.Caller{}, publicgateway.ErrUnauthorized
	}
	return s.caller, nil
}

type gatewayQueueHarness struct {
	node   *reachNode
	proc   *publicgateway.Processor
	queue  *publicgateway.QueueAdmission
	caller publicgateway.Caller
}

func newGatewayQueueHarness(t *testing.T, limits publicgateway.CallerLimits, audit publicgateway.AuditHook) *gatewayQueueHarness {
	t.Helper()
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	na := a2aPub(a)
	nb := a2aPub(b)
	na.Agents = []string{"gateway"}
	nb.Agents = []string{"worker"}
	rs.publish([]roster.Node{
		withListen(na, "https://"+a.listen),
		withListen(nb, "https://"+b.listen),
	}, a, b)
	if _, err := identity.CreateAgentKey(a.dataDir, a.cfg.NodeID, "gateway"); err != nil {
		t.Fatal(err)
	}
	gwCfg := config.PublicGatewayConfig{
		SchemaVersion: config.PublicGatewaySchemaVersion,
		Enabled:       true,
		GatewayID:     "gateway-a",
		GatewayAgent:  "gateway",
		Auth:          config.PublicGatewayAuthConfig{Mode: "signed_request"},
		Limits:        config.DefaultPublicGatewayLimits(),
		Audit: config.PublicGatewayAuditConfig{
			Enabled: true, EventStream: "gateway", FailClosedOnUnavailable: true,
		},
	}
	gwCfg.Limits.GatewayQueueSharePercent = 25
	a.cfg.PublicGateway = gwCfg
	if err := a.SetOutboxQueueCapacity(8); err != nil {
		t.Fatal(err)
	}
	queue := a.QueueAdmission()
	rosterView := publicgateway.RosterSnapshot{
		LocalNode: "a",
		Nodes: map[string]publicgateway.RosterNode{
			"a": {Agents: []string{"gateway"}},
			"b": {Agents: []string{"worker"}},
		},
	}
	gid, err := publicgateway.LoadGatewayIdentity(a.dataDir, a.cfg.NodeID, "gateway", rosterView)
	if err != nil {
		t.Fatal(err)
	}
	defaultDest := publicgateway.Destination{Node: "b", Agent: "worker"}
	caller := publicgateway.Caller{
		Principal: "gateway-caller:c1", GatewayAgent: "gateway", KeyID: "k1", Revision: 1,
		AllowedDestinations: []publicgateway.Destination{defaultDest},
		DefaultDestination:  &defaultDest,
		Limits:              limits,
	}
	source := staticCallerSource{caller: caller}
	authorizer, err := publicgateway.NewAuthorizer(gwCfg, source, rosterView, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := publicgateway.NewSubmissionCapabilityWithQueue(
		gwCfg, gid, rosterView, source, a.GatewaySubmissionSink(), queue, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if audit == nil {
		audit = publicgateway.AuditFunc(func(context.Context, publicgateway.AuditEvent) error { return nil })
	}
	proc, err := publicgateway.NewProcessorWithOptions(gwCfg, authorizer, capability, audit, publicgateway.ProcessorOptions{
		Metrics: publicgateway.NewMetrics(),
		Now:     time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &gatewayQueueHarness{node: a, proc: proc, queue: queue, caller: caller}
}

func (h *gatewayQueueHarness) sendMessage(t *testing.T, seq int, messageID, text string) publicgateway.ProcessResult {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","method":"message/send","id":"req-%d","params":{"message":{"role":"user","messageId":"%s","parts":[{"kind":"text","text":"%s"}],"metadata":{"peer":"b/worker"}}}}`, seq, messageID, text)
	rec := httptest.NewRecorder()
	return h.proc.Handle(context.Background(), rec, &publicgateway.AuthenticatedRequest{
		Caller: h.caller, ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body),
	})
}

func TestGatewayQueueShareProtectsDirectSendOnNativeOutbox(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	na := a2aPub(a)
	nb := a2aPub(b)
	na.Agents = []string{"gateway"}
	nb.Agents = []string{"worker"}
	rs.publish([]roster.Node{
		withListen(na, "https://"+a.listen),
		withListen(nb, "https://"+b.listen),
	}, a, b)
	if _, err := identity.CreateAgentKey(a.dataDir, a.cfg.NodeID, "gateway"); err != nil {
		t.Fatal(err)
	}
	gwCfg := config.PublicGatewayConfig{
		SchemaVersion: config.PublicGatewaySchemaVersion,
		Enabled:       true,
		GatewayID:     "gateway-a",
		GatewayAgent:  "gateway",
		Auth:          config.PublicGatewayAuthConfig{Mode: "signed_request"},
		Limits:        config.DefaultPublicGatewayLimits(),
		Audit: config.PublicGatewayAuditConfig{
			Enabled: true, EventStream: "gateway", FailClosedOnUnavailable: true,
		},
	}
	gwCfg.Limits.GatewayQueueSharePercent = 25
	a.cfg.PublicGateway = gwCfg
	if err := a.SetOutboxQueueCapacity(8); err != nil {
		t.Fatal(err)
	}
	queue := a.QueueAdmission()
	total, gatewayCap := queue.Capacity()
	if total != 8 || gatewayCap != 2 {
		t.Fatalf("native queue capacity = %d/%d, want total 8 gateway share 2", total, gatewayCap)
	}
	rosterView := publicgateway.RosterSnapshot{
		LocalNode: "a",
		Nodes: map[string]publicgateway.RosterNode{
			"a": {Agents: []string{"gateway"}},
			"b": {Agents: []string{"worker"}},
		},
	}
	gid, err := publicgateway.LoadGatewayIdentity(a.dataDir, a.cfg.NodeID, "gateway", rosterView)
	if err != nil {
		t.Fatal(err)
	}
	limits := publicgateway.CallerLimits{
		RatePerMinute: 60, Burst: 10, MaxInflight: 2,
		MaxTextBytes: 64, MaxPending: 10, MaxDeadlineSeconds: 120,
	}
	defaultDest := publicgateway.Destination{Node: "b", Agent: "worker"}
	caller := publicgateway.Caller{
		Principal: "gateway-caller:c1", GatewayAgent: "gateway", KeyID: "k1", Revision: 1,
		AllowedDestinations: []publicgateway.Destination{defaultDest},
		DefaultDestination:  &defaultDest,
		Limits:              limits,
	}
	source := staticCallerSource{caller: caller}
	authorizer, err := publicgateway.NewAuthorizer(gwCfg, source, rosterView, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := publicgateway.NewSubmissionCapabilityWithQueue(
		gwCfg, gid, rosterView, source, a.GatewaySubmissionSink(), queue, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	audit := publicgateway.AuditFunc(func(context.Context, publicgateway.AuditEvent) error { return nil })
	metrics := publicgateway.NewMetrics()
	proc, err := publicgateway.NewProcessorWithOptions(gwCfg, authorizer, capability, audit, publicgateway.ProcessorOptions{
		Metrics: metrics,
		Now:     time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	sendGateway := func(seq int, text string) publicgateway.ProcessResult {
		t.Helper()
		messageID := fmt.Sprintf("11111111-1111-4111-8111-%012d", seq)
		body := fmt.Sprintf(`{"jsonrpc":"2.0","method":"message/send","id":"req-%d","params":{"message":{"role":"user","messageId":"%s","parts":[{"kind":"text","text":"%s"}],"metadata":{"peer":"b/worker"}}}}`, seq, messageID, text)
		rec := httptest.NewRecorder()
		return proc.Handle(context.Background(), rec, &publicgateway.AuthenticatedRequest{
			Caller: caller, ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body),
		})
	}

	first := sendGateway(1, "gateway one")
	if !first.Success || first.NativeMessageID == "" || first.PendingReservationID == "" || first.QueueReservationID == "" {
		t.Fatalf("first gateway send = %+v", first)
	}
	if stats := queue.Stats(); stats.GatewayUsed != 1 || stats.DirectUsed != 0 {
		t.Fatalf("queue after first gateway send = %+v", stats)
	}
	retry := sendGateway(1, "gateway one")
	if !retry.Success || retry.NativeMessageID != first.NativeMessageID {
		t.Fatalf("idempotent gateway retry = %+v, want native id %s", retry, first.NativeMessageID)
	}
	if retry.PendingReservationID != "" || retry.QueueReservationID != "" {
		t.Fatalf("idempotent retry exposed reservations: %+v", retry)
	}
	if stats := queue.Stats(); stats.GatewayUsed != 1 {
		t.Fatalf("idempotent retry leaked native queue slot: %+v", stats)
	}
	if pending := proc.Admission().PendingFor("gateway-caller:c1"); pending != 1 {
		t.Fatalf("idempotent retry leaked pending quota: %d", pending)
	}
	rows := a.st.ListOut(func(o *store.OutRecord) bool { return o.IdempotencyKey != "" })
	if len(rows) != 1 {
		t.Fatalf("gateway retry rows = %d, want 1", len(rows))
	}
	second := sendGateway(2, "gateway two")
	if !second.Success || second.NativeMessageID == "" {
		t.Fatalf("second gateway send = %+v", second)
	}
	if stats := queue.Stats(); stats.GatewayUsed != 2 || stats.GatewayCap != 2 {
		t.Fatalf("queue at gateway share = %+v", stats)
	}
	if pending := proc.Admission().PendingFor("gateway-caller:c1"); pending != 2 {
		t.Fatalf("pending after two accepted rows = %d, want 2", pending)
	}
	third := sendGateway(3, "gateway three")
	if third.Success || third.Status != 429 || third.Reason != "gateway_queue_full" {
		t.Fatalf("gateway send past share = %+v", third)
	}
	if rows := a.st.ListOut(func(o *store.OutRecord) bool { return o.IdempotencyKey != "" }); len(rows) != 2 {
		t.Fatalf("refused gateway send wrote a row: %d rows", len(rows))
	}

	// Direct/local send shares the same controller but uses capacity reserved
	// from gateway occupancy and succeeds while the gateway share is full.
	directAny, err := postSend(t, a, `{"to":"b","text":"direct while gateway is full"}`)
	if err != nil {
		t.Fatalf("direct send under gateway saturation: %v", err)
	}
	direct, ok := directAny.(*localapi.SendResponse)
	if !ok || direct.MsgID == "" {
		t.Fatalf("direct send response = %+v", directAny)
	}
	if stats := queue.Stats(); stats.GatewayUsed != 2 || stats.DirectUsed != 1 || stats.Available != 5 {
		t.Fatalf("queue after direct send = %+v", stats)
	}
	if err := a.st.UpdateOut(first.NativeMessageID, func(r *store.OutRecord) error {
		r.SetState(envelope.Done, "terminal in test")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if stats := queue.Stats(); stats.GatewayUsed != 1 || stats.DirectUsed != 1 {
		t.Fatalf("gateway terminal state did not release queue slot: %+v", stats)
	}
	if pending := proc.Admission().PendingFor("gateway-caller:c1"); pending != 1 {
		t.Fatalf("gateway terminal state did not release pending quota: %d", pending)
	}
	if err := a.st.UpdateOut(direct.MsgID, func(r *store.OutRecord) error {
		r.SetState(envelope.Done, "terminal in test")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if stats := queue.Stats(); stats.DirectUsed != 0 || stats.GatewayUsed != 1 {
		t.Fatalf("direct terminal state did not release queue slot: %+v", stats)
	}
	if pending := proc.Admission().PendingFor("gateway-caller:c1"); pending != 1 {
		t.Fatalf("direct terminal state changed gateway pending quota: %d", pending)
	}
	if err := a.st.UpdateOut(second.NativeMessageID, func(r *store.OutRecord) error {
		r.SetState(envelope.Rejected, "terminal in test")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if stats := queue.Stats(); stats.GatewayUsed != 0 || stats.DirectUsed != 0 || stats.Available != 8 {
		t.Fatalf("terminal states leaked queue reservations: %+v", stats)
	}
	if pending := proc.Admission().PendingFor("gateway-caller:c1"); pending != 0 {
		t.Fatalf("terminal states leaked pending quota: %d", pending)
	}
	// A terminal expired row also releases both reservations.
	expiring := sendGateway(3, "gateway three")
	if !expiring.Success || expiring.NativeMessageID == "" {
		t.Fatalf("send after terminal release = %+v", expiring)
	}
	if pending := proc.Admission().PendingFor("gateway-caller:c1"); pending != 1 {
		t.Fatalf("pending after accepted send = %d, want 1", pending)
	}
	if err := a.st.UpdateOut(expiring.NativeMessageID, func(r *store.OutRecord) error {
		r.SetState(envelope.Expired, "terminal in test")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pending := proc.Admission().PendingFor("gateway-caller:c1"); pending != 0 {
		t.Fatalf("expired row leaked pending quota: %d", pending)
	}
	if stats := queue.Stats(); stats.GatewayUsed != 0 || stats.DirectUsed != 0 || stats.Available != 8 {
		t.Fatalf("expired row leaked queue reservations: %+v", stats)
	}
	if snap := metrics.Snapshot(); snap.QueueRejections != 1 {
		t.Fatalf("gateway queue rejection metric = %+v", snap)
	}
}

func TestGatewayPendingQuotaTerminalReleaseAndIdempotentBoundary(t *testing.T) {
	limits := publicgateway.CallerLimits{
		RatePerMinute: 60, Burst: 10, MaxInflight: 2,
		MaxTextBytes: 64, MaxPending: 2, MaxDeadlineSeconds: 120,
	}
	h := newGatewayQueueHarness(t, limits, nil)
	firstID := "11111111-1111-4111-8111-000000000001"
	secondID := "11111111-1111-4111-8111-000000000002"
	thirdID := "11111111-1111-4111-8111-000000000003"

	first := h.sendMessage(t, 1, firstID, "first payload")
	if !first.Success || first.NativeMessageID == "" || first.PendingReservationID == "" || first.QueueReservationID == "" {
		t.Fatalf("first send = %+v", first)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 1 {
		t.Fatalf("pending after first send = %d", pending)
	}
	retry := h.sendMessage(t, 2, firstID, "first payload")
	if !retry.Success || retry.NativeMessageID != first.NativeMessageID || retry.PendingReservationID != "" || retry.QueueReservationID != "" {
		t.Fatalf("reused retry = %+v", retry)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 1 {
		t.Fatalf("reused retry changed pending = %d", pending)
	}
	if stats := h.queue.Stats(); stats.GatewayUsed != 1 {
		t.Fatalf("reused retry changed queue = %+v", stats)
	}

	second := h.sendMessage(t, 3, secondID, "second payload")
	if !second.Success || second.NativeMessageID == "" || second.PendingReservationID == "" || second.QueueReservationID == "" {
		t.Fatalf("second send = %+v", second)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 2 {
		t.Fatalf("pending after second send = %d", pending)
	}
	rowsBefore := len(h.node.st.ListOut(func(o *store.OutRecord) bool { return o.IdempotencyKey != "" }))
	if rowsBefore != 2 {
		t.Fatalf("rows before boundary retries = %d, want 2", rowsBefore)
	}

	// With pending quota saturated, an identical retry with a fresh request id
	// must reuse the original row instead of hitting pending_quota_exceeded.
	saturatedRetry := h.sendMessage(t, 4, firstID, "first payload")
	if !saturatedRetry.Success || saturatedRetry.NativeMessageID != first.NativeMessageID ||
		saturatedRetry.PendingReservationID != "" || saturatedRetry.QueueReservationID != "" {
		t.Fatalf("saturated reused retry = %+v", saturatedRetry)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 2 {
		t.Fatalf("saturated reused retry changed pending = %d", pending)
	}
	if stats := h.queue.Stats(); stats.GatewayUsed != 2 {
		t.Fatalf("saturated reused retry changed queue = %+v", stats)
	}

	// A conflicting payload for the same message id returns conflict even when
	// pending quota is saturated.
	conflict := h.sendMessage(t, 5, firstID, "different payload")
	if conflict.Success || conflict.Status != 409 || conflict.ErrorCode != publicgateway.ErrorCodeConflict {
		t.Fatalf("saturated conflict retry = %+v", conflict)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 2 {
		t.Fatalf("saturated conflict retry changed pending = %d", pending)
	}
	if stats := h.queue.Stats(); stats.GatewayUsed != 2 {
		t.Fatalf("saturated conflict retry changed queue = %+v", stats)
	}

	// A genuinely new message is still rejected while pending quota is full.
	refused := h.sendMessage(t, 6, thirdID, "third payload")
	if refused.Success || refused.Status != 429 || refused.ErrorCode != publicgateway.ErrorCodeRateLimited ||
		refused.Reason != "pending_quota_exceeded" {
		t.Fatalf("new message under saturated pending = %+v", refused)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 2 {
		t.Fatalf("rejected new message changed pending = %d", pending)
	}
	if rows := h.node.st.ListOut(func(o *store.OutRecord) bool { return o.IdempotencyKey != "" }); len(rows) != rowsBefore {
		t.Fatalf("boundary requests wrote rows: got %d want %d", len(rows), rowsBefore)
	}

	// Terminal transitions release both pending quota and queue capacity.
	if err := h.node.st.UpdateOut(first.NativeMessageID, func(r *store.OutRecord) error {
		r.SetState(envelope.Done, "terminal in test")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 1 {
		t.Fatalf("pending after DONE = %d, want 1", pending)
	}
	if stats := h.queue.Stats(); stats.GatewayUsed != 1 {
		t.Fatalf("queue after DONE = %+v", stats)
	}
	if err := h.node.st.UpdateOut(second.NativeMessageID, func(r *store.OutRecord) error {
		r.SetState(envelope.Rejected, "terminal in test")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 0 {
		t.Fatalf("pending after REJECTED = %d, want 0", pending)
	}
	if stats := h.queue.Stats(); stats.GatewayUsed != 0 || stats.Available != 8 {
		t.Fatalf("queue after REJECTED = %+v", stats)
	}

	// Reusing a terminal row after release still consumes no reservations.
	terminalRetry := h.sendMessage(t, 7, firstID, "first payload")
	if !terminalRetry.Success || terminalRetry.NativeMessageID != first.NativeMessageID ||
		terminalRetry.PendingReservationID != "" || terminalRetry.QueueReservationID != "" {
		t.Fatalf("terminal reused retry = %+v", terminalRetry)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 0 {
		t.Fatalf("terminal retry revived pending = %d", pending)
	}
	if stats := h.queue.Stats(); stats.GatewayUsed != 0 {
		t.Fatalf("terminal retry revived queue = %+v", stats)
	}

	// A new row becomes accepted again and EXPIRED releases its reservations.
	third := h.sendMessage(t, 8, thirdID, "third payload")
	if !third.Success || third.NativeMessageID == "" {
		t.Fatalf("send after pending release = %+v", third)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 1 {
		t.Fatalf("pending after new send = %d, want 1", pending)
	}
	if err := h.node.st.UpdateOut(third.NativeMessageID, func(r *store.OutRecord) error {
		r.SetState(envelope.Expired, "terminal in test")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 0 {
		t.Fatalf("pending after EXPIRED = %d, want 0", pending)
	}
	if stats := h.queue.Stats(); stats.GatewayUsed != 0 || stats.Available != 8 {
		t.Fatalf("queue after EXPIRED = %+v", stats)
	}
	if snap := h.proc.Metrics().Snapshot(); snap.PendingRejections != 1 {
		t.Fatalf("pending rejection metric = %+v", snap)
	}
}

func TestGatewayTerminalAuditFailureReleasesPendingAndQueueTokens(t *testing.T) {
	failed := false
	audit := publicgateway.AuditFunc(func(_ context.Context, ev publicgateway.AuditEvent) error {
		if ev.Event == publicgateway.AuditEventSubmissionOutcome &&
			ev.Decision == publicgateway.AuditDecisionAccepted && !failed {
			failed = true
			return errors.New("audit unavailable")
		}
		return nil
	})
	limits := publicgateway.CallerLimits{
		RatePerMinute: 60, Burst: 10, MaxInflight: 2,
		MaxTextBytes: 64, MaxPending: 1, MaxDeadlineSeconds: 120,
	}
	h := newGatewayQueueHarness(t, limits, audit)
	messageID := "11111111-1111-4111-8111-000000000011"
	result := h.sendMessage(t, 1, messageID, "terminal audit failure")
	if result.Success || result.Status != 503 || result.ErrorCode != publicgateway.ErrorCodeUnavailable ||
		result.Reason != "audit_unavailable" {
		t.Fatalf("terminal audit failure result = %+v", result)
	}
	if result.NativeMessageID == "" || result.PendingReservationID == "" || result.QueueReservationID == "" {
		t.Fatalf("terminal audit failure lost accepted tokens: %+v", result)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 1 {
		t.Fatalf("pending after terminal audit failure = %d, want 1", pending)
	}
	if stats := h.queue.Stats(); stats.GatewayUsed != 1 {
		t.Fatalf("queue after terminal audit failure = %+v", stats)
	}
	// Even though the processor returned an error, the accepted row's tokens
	// are bound to its native MsgID and released by the terminal hook.
	second := h.sendMessage(t, 2, "11111111-1111-4111-8111-000000000012", "still saturated")
	if second.Success || second.Status != 429 || second.Reason != "pending_quota_exceeded" {
		t.Fatalf("send before terminal release = %+v", second)
	}
	if err := h.node.st.UpdateOut(result.NativeMessageID, func(r *store.OutRecord) error {
		r.SetState(envelope.Done, "terminal in test")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 0 {
		t.Fatalf("terminal audit failure leaked pending = %d", pending)
	}
	if stats := h.queue.Stats(); stats.GatewayUsed != 0 || stats.Available != 8 {
		t.Fatalf("terminal audit failure leaked queue = %+v", stats)
	}
	next := h.sendMessage(t, 3, "11111111-1111-4111-8111-000000000013", "after release")
	if !next.Success || next.NativeMessageID == "" || next.PendingReservationID == "" || next.QueueReservationID == "" {
		t.Fatalf("send after terminal release = %+v", next)
	}
	if err := h.node.st.UpdateOut(next.NativeMessageID, func(r *store.OutRecord) error {
		r.SetState(envelope.Expired, "terminal in test")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pending := h.proc.Admission().PendingFor("gateway-caller:c1"); pending != 0 {
		t.Fatalf("pending after final terminal = %d", pending)
	}
}
