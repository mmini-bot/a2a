package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/publicgateway"
	"github.com/mmini-bot/a2a/internal/store"
)

// NativeOutboxCapacity is the real total capacity of the native outbox queue
// admission controller shared by direct/local sends and gateway submissions.
// Direct sends reserve from the direct class; gateway submissions are limited
// to the configured share percentage of this same total.
const NativeOutboxCapacity = 1024

func (n *Node) queueSharePercent() int {
	share := config.DefaultPublicGatewayLimits().GatewayQueueSharePercent
	if n != nil && n.cfg != nil {
		if v := n.cfg.PublicGateway.Limits.GatewayQueueSharePercent; v > 0 && v <= publicgateway.MaxQueueSharePercent {
			share = v
		}
	}
	return share
}

func (n *Node) newOutboxQueue() (*publicgateway.QueueAdmission, error) {
	total := NativeOutboxCapacity
	if n.outboxQueueCapacity > 0 {
		total = n.outboxQueueCapacity
	}
	if n.cfg != nil && n.cfg.PublicGateway.Enabled {
		if q, err := publicgateway.NewQueueAdmissionForConfig(n.cfg.PublicGateway, total); err == nil {
			return q, nil
		}
	}
	return publicgateway.NewQueueAdmission(total, n.queueSharePercent())
}

// ensureOutboxQueue lazily creates the native queue controller and installs
// the terminal-state hook on the store. It is safe to call repeatedly and from
// test nodes that were built without going through run.
func (n *Node) ensureOutboxQueue() *publicgateway.QueueAdmission {
	if n == nil {
		return nil
	}
	n.outboxQueueMu.Lock()
	defer n.outboxQueueMu.Unlock()
	if n.outboxQueue != nil {
		return n.outboxQueue
	}
	q, err := n.newOutboxQueue()
	if err != nil || q == nil {
		return nil
	}
	n.outboxQueue = q
	if n.outboxQueueTokens == nil {
		n.outboxQueueTokens = map[string]string{}
	}
	if n.outboxPendingTokens == nil {
		n.outboxPendingTokens = map[string]*publicgateway.PendingReservation{}
	}
	if n.st != nil {
		n.st.SetOutboxTerminalHook(n.onOutboxTerminal)
	}
	return q
}

// QueueAdmission returns the native outbox queue controller shared by the
// native send path and gateway submissions.
func (n *Node) QueueAdmission() *publicgateway.QueueAdmission {
	if n == nil {
		return nil
	}
	return n.ensureOutboxQueue()
}

// SetQueueAdmission installs an explicit shared queue controller, for local
// wiring and integration tests that need a smaller total capacity.
func (n *Node) SetQueueAdmission(q *publicgateway.QueueAdmission) error {
	if n == nil || q == nil {
		return errors.New("outbox queue admission is required")
	}
	n.outboxQueueMu.Lock()
	defer n.outboxQueueMu.Unlock()
	n.outboxQueue = q
	if n.outboxQueueTokens == nil {
		n.outboxQueueTokens = map[string]string{}
	}
	if n.outboxPendingTokens == nil {
		n.outboxPendingTokens = map[string]*publicgateway.PendingReservation{}
	}
	if n.st != nil {
		n.st.SetOutboxTerminalHook(n.onOutboxTerminal)
	}
	return nil
}

// SetOutboxQueueCapacity sets the total capacity used before the queue
// controller is first created. It exists for deterministic local tests.
func (n *Node) SetOutboxQueueCapacity(total int) error {
	if n == nil || total <= 0 || total > publicgateway.MaxQueueCapacity {
		return errors.New("outbox queue capacity is invalid")
	}
	n.outboxQueueMu.Lock()
	defer n.outboxQueueMu.Unlock()
	if n.outboxQueue != nil {
		return errors.New("outbox queue admission already initialized")
	}
	n.outboxQueueCapacity = total
	return nil
}

func (n *Node) trackOutboxQueueToken(msgID, token string) {
	if n == nil || msgID == "" || token == "" {
		return
	}
	var old string
	n.outboxQueueMu.Lock()
	if n.outboxQueueTokens == nil {
		n.outboxQueueTokens = map[string]string{}
	}
	old = n.outboxQueueTokens[msgID]
	n.outboxQueueTokens[msgID] = token
	q := n.outboxQueue
	n.outboxQueueMu.Unlock()
	if old != "" && old != token && q != nil {
		q.ReleaseToken(old)
	}
	n.releaseOutboxQueueTokenIfFinal(msgID)
}

func (n *Node) releaseOutboxQueueTokenIfFinal(msgID string) {
	if n == nil || n.st == nil || msgID == "" {
		return
	}
	if row, ok := n.st.GetOut(msgID); ok && row.Final() {
		n.releaseOutboxQueueToken(msgID)
	}
}

func (n *Node) releaseOutboxQueueToken(msgID string) {
	if n == nil || msgID == "" {
		return
	}
	n.outboxQueueMu.Lock()
	token := n.outboxQueueTokens[msgID]
	delete(n.outboxQueueTokens, msgID)
	q := n.outboxQueue
	n.outboxQueueMu.Unlock()
	if token != "" && q != nil {
		q.ReleaseToken(token)
	}
}

func (n *Node) trackOutboxPendingToken(msgID string, reservation *publicgateway.PendingReservation) {
	if n == nil || msgID == "" || reservation == nil {
		return
	}
	n.outboxQueueMu.Lock()
	if n.outboxPendingTokens == nil {
		n.outboxPendingTokens = map[string]*publicgateway.PendingReservation{}
	}
	old := n.outboxPendingTokens[msgID]
	n.outboxPendingTokens[msgID] = reservation
	n.outboxQueueMu.Unlock()
	if old != nil && old != reservation {
		old.Release()
	}
	if n.st != nil {
		if row, ok := n.st.GetOut(msgID); ok && row.Final() {
			n.releaseOutboxPendingToken(msgID)
		}
	}
}

func (n *Node) releaseOutboxPendingToken(msgID string) {
	if n == nil || msgID == "" {
		return
	}
	n.outboxQueueMu.Lock()
	reservation := n.outboxPendingTokens[msgID]
	delete(n.outboxPendingTokens, msgID)
	n.outboxQueueMu.Unlock()
	if reservation != nil {
		reservation.Release()
	}
}

func (n *Node) onOutboxTerminal(o *store.OutRecord) {
	if o == nil {
		return
	}
	n.releaseOutboxQueueToken(o.MsgID)
	n.releaseOutboxPendingToken(o.MsgID)
}

// nativeGatewaySubmissionSink maps the narrow public gateway submission
// contract onto the native send path. It shares the node's queue controller:
// the gateway reservation carried in ctx is registered against the new native
// row and released by the store's terminal hook; idempotent retries reuse the
// existing row and never take a second queue slot.
type nativeGatewaySubmissionSink struct {
	n *Node
}

// GatewaySubmissionSink returns the production native adapter for the public
// gateway submission capability.
func (n *Node) GatewaySubmissionSink() publicgateway.SubmissionSink {
	return nativeGatewaySubmissionSink{n: n}
}

func (s nativeGatewaySubmissionSink) Submit(ctx context.Context, sub publicgateway.Submission) (publicgateway.SubmissionResult, error) {
	n := s.n
	if n == nil || n.cfg == nil || !sub.Verified() {
		return publicgateway.SubmissionResult{}, publicgateway.ErrSubmissionUnavailable
	}
	agent := sub.GatewayAgent
	if !agenttok.ValidAgent(agent) || agent == agenttok.OperatorAgent || agent != n.cfg.PublicGateway.GatewayAgent {
		return publicgateway.SubmissionResult{}, publicgateway.ErrSubmissionUnavailable
	}
	remaining := sub.Deadline.Sub(time.Now())
	deadlineSeconds := int64(remaining / time.Second)
	if deadlineSeconds < 1 {
		return publicgateway.SubmissionResult{}, publicgateway.ErrSubmissionUnavailable
	}
	if deadlineSeconds > 7*24*3600 {
		deadlineSeconds = 7 * 24 * 3600
	}
	req := localapi.SendRequest{
		To:             sub.Destination.String(),
		FromAgent:      agent,
		Kind:           string(envelope.KindText),
		Text:           sub.Text,
		ContentType:    sub.ContentType,
		IdempotencyKey: sub.IdempotencyKey,
		DeadlineS:      deadlineSeconds,
		AllowLongText:  len(sub.Text) > envelope.MaxInlineText,
	}
	scope := agenttok.Scope{Kind: agenttok.KindAgent, ID: n.cfg.NodeID + "/" + agent}
	if ctx == nil {
		ctx = context.Background()
	}
	r, err := http.NewRequestWithContext(context.WithValue(ctx, principalKey{}, scope), http.MethodPost, "/local/v1/send", nil)
	if err != nil {
		return publicgateway.SubmissionResult{}, publicgateway.ErrSubmissionUnavailable
	}
	r.RemoteAddr = "gateway"
	var reused bool
	var queueToken string
	res, err := n.sendDecodedTracked(r, req, &reused, &queueToken)
	if err != nil {
		if errors.Is(err, publicgateway.ErrPendingQuota) {
			return publicgateway.SubmissionResult{}, publicgateway.ErrPendingQuota
		}
		var le *localapi.Error
		if errors.As(err, &le) {
			if le.Code == localapi.CodeConflict {
				return publicgateway.SubmissionResult{}, publicgateway.ErrSubmissionConflict
			}
			return publicgateway.SubmissionResult{}, fmt.Errorf("%w: %s", publicgateway.ErrSubmissionUnavailable, le.Code)
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return publicgateway.SubmissionResult{}, publicgateway.ErrSubmissionUnavailable
		}
		return publicgateway.SubmissionResult{}, fmt.Errorf("%w: native send failed", publicgateway.ErrSubmissionUnavailable)
	}
	sent, ok := res.(*localapi.SendResponse)
	if !ok || sent == nil || sent.MsgID == "" {
		return publicgateway.SubmissionResult{}, publicgateway.ErrSubmissionUnavailable
	}
	result := publicgateway.SubmissionResult{NativeMessageID: sent.MsgID, Disposition: publicgateway.SubmissionDispositionCreated}
	if queueToken != "" {
		result.QueueReservationID = queueToken
	}
	if reused {
		result.Disposition = publicgateway.SubmissionDispositionReused
		result.Reused = true
	}
	return result, nil
}

// PreflightSubmission classifies an idempotent gateway retry before the
// capability reserves a new queue slot. It performs no side effect.
func (s nativeGatewaySubmissionSink) PreflightSubmission(_ context.Context, sub publicgateway.Submission) (publicgateway.SubmissionDisposition, error) {
	n := s.n
	if n == nil || n.cfg == nil || !sub.Verified() || n.st == nil {
		return "", errors.New("native gateway sink unavailable")
	}
	if sub.IdempotencyKey == "" {
		return publicgateway.SubmissionDispositionCreated, nil
	}
	existing, ok := n.st.FindOutByIdem(sub.IdempotencyKey)
	if !ok {
		return publicgateway.SubmissionDispositionCreated, nil
	}
	payloadHash := envelope.PayloadHash([]byte(sub.Text))
	if _, err := n.idemSendResult(existing, sub.Destination.Node, sub.Destination.Agent, envelope.KindText,
		sub.GatewayAgent, payloadHash, "", "", sub.ContentType, nil); err != nil {
		var le *localapi.Error
		if errors.As(err, &le) && le.Code == localapi.CodeConflict {
			return publicgateway.SubmissionDispositionConflict, nil
		}
		return publicgateway.SubmissionDispositionConflict, nil
	}
	return publicgateway.SubmissionDispositionReused, nil
}
