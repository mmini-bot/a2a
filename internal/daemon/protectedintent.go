package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"crypto/ed25519"
	"github.com/mmini-bot/a2a/internal/agenttok"

	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	client "github.com/mmini-bot/a2a/internal/delegationissuanceclient"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationsender"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func (n *Node) intentsStoreExists() bool {
	if n == nil || n.dataDir == "" {
		return false
	}
	for _, p := range []string{
		filepath.Join(n.dataDir, "state", "delegation-intents"),
		filepath.Join(n.dataDir, "protected", "delegation-intents.head"),
	} {
		if _, err := os.Lstat(p); err == nil {
			return true
		}
	}
	return false
}

// openDelegationIntents opens the live sender intent manager for provisioned
// sender nodes (and legacy test nodes that hold an intent journal).
func (n *Node) openDelegationIntents() error {
	if n == nil {
		return nil
	}
	if n.delegationIntents != nil {
		return nil
	}
	if n.delegationMode == delegationprovisioning.ModeRetired ||
		n.delegationMode == delegationprovisioning.ModeUnprovisioned ||
		n.delegationMode == delegationprovisioning.ModeProvisioning {
		return nil
	}
	if !n.hasDelegationRole(delegationprovisioning.RoleSender) && !n.intentsStoreExists() {
		return nil
	}
	if !n.intentsStoreExists() {
		return nil
	}
	mgr, err := delegationintents.OpenManager(delegationintents.Options{
		DataDir: n.dataDir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign,
		Outbox: n.st, Policy: n.delegationPolicy, Logger: n.log,
		Now: func() (time.Time, error) {
			tt, err := n.admissionQueryTime()
			if err != nil {
				return time.Time{}, err
			}
			return tt.Now.UTC(), nil
		},
	})
	if err != nil {
		return fmt.Errorf("%w: %w: %v", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	if n.rs != nil {
		if r, _ := n.rs.Current(); r != nil {
			mgr.SetRoster(r)
		}
	}
	mgr.SetOnDurable(func(msgID string) {
		n.onEvidenceDurable(msgID)
	})
	n.delegationIntents = mgr
	n.st.SetOutboxPurgeGate(mgr.PurgeAllowed)
	return nil
}

func (n *Node) onEvidenceDurable(msgID string) {
	if n == nil || n.delegationIntents == nil {
		return
	}
	// Live durability notifications reconcile only the affected row; global
	// crash reconciliation of preparing/requested intents belongs to recovery.
	if _, err := n.delegationIntents.ReconcileRow(msgID); err != nil {
		n.log.Error("protected evidence reconciliation failed", "msg_id", msgID, "err", err.Error())
	}
	if _, err := n.delegationIntents.ReconcileEvidence(); err != nil {
		n.log.Error("protected evidence pass failed", "msg_id", msgID, "err", err.Error())
	}
}

func (n *Node) ensureDelegationIntents() error {
	if n == nil {
		return errors.New("node unavailable")
	}
	if n.delegationIntents != nil {
		return nil
	}
	n.delegationAuthMu.Lock()
	defer n.delegationAuthMu.Unlock()
	if n.delegationIntents != nil {
		return nil
	}
	return n.openDelegationIntents()
}

func protectedResponseFromIntent(i *delegationintents.Intent) localapi.ProtectedSendResponse {
	if i == nil {
		return localapi.ProtectedSendResponse{State: "refused"}
	}
	return localapi.ProtectedSendResponse{
		RequestID: i.RequestID, MsgID: i.MsgID, RuleID: i.RuleID,
		State: i.State, Attempt: i.Attempt, ActionDigest: i.ActionDigest,
		LogicalDigest: i.LogicalDigest, CredentialID: i.CredentialID,
		CredentialDigest: i.CredentialDigest, ReceiptDigest: i.ReceiptDigest,
		AttestationDigest: i.AttestationDigest, AttestationRequestDigest: i.AttestationRequestDigest,
		Deadline: i.Deadline, Reason: i.Reason,
	}
}

func (n *Node) protectedSendRefused(req localapi.ProtectedSendRequest, reason string) localapi.ProtectedSendResponse {
	return localapi.ProtectedSendResponse{
		RequestID: req.RequestID, RuleID: req.RuleID, State: "refused", Reason: reason,
	}
}

func (n *Node) protectedSendAuthorized(r *http.Request, rule *delegationpolicy.Rule) bool {
	p := principalOf(r)
	if p.IsOperator() {
		return true
	}
	if p.Kind == agenttok.KindAgent && p.Actor() == rule.SubjectAgent {
		if p.Node() != "" && p.Node() != n.cfg.NodeID {
			return false
		}
		return true
	}
	return false
}

func (n *Node) protectedSendSetup(ruleID string) (*delegationpolicy.Rule, ed25519.PrivateKey, []byte, time.Time, error) {
	if n == nil || n.cfg == nil || n.keys == nil {
		return nil, nil, nil, time.Time{}, errors.New("node unavailable")
	}
	mode, _, merr := n.currentDelegationMode()
	if merr != nil || (mode != "" && mode != delegationprovisioning.ModeUnprovisioned && mode != delegationprovisioning.ModeNormal) {
		return nil, nil, nil, time.Time{}, fmt.Errorf("protected sends require normal mode (mode %s)", mode)
	}
	if n.delegationPolicy == nil || !n.policyRosterCurrent() {
		return nil, nil, nil, time.Time{}, errors.New("delegation policy is not current")
	}
	var rule *delegationpolicy.Rule
	for i := range n.delegationPolicy.Rules {
		if n.delegationPolicy.Rules[i].RuleID == ruleID {
			rule = &n.delegationPolicy.Rules[i]
			break
		}
	}
	if rule == nil || !rule.Enabled || rule.SubjectNode != n.cfg.NodeID {
		return nil, nil, nil, time.Time{}, errors.New("rule is not enabled for this subject node")
	}
	r, raw := n.rs.Current()
	if r == nil || len(raw) == 0 {
		return nil, nil, nil, time.Time{}, errors.New("roster unavailable")
	}
	policyPub, perr := n.cfg.PolicyPublicKey()
	if perr != nil {
		return nil, nil, nil, time.Time{}, errors.New("delegation policy key unavailable")
	}
	protection, proterr := n.protectionChange()
	if proterr != nil {
		return nil, nil, nil, time.Time{}, fmt.Errorf("protection head unavailable: %v", proterr)
	}
	{
		roles := make([]string, 0, len(n.delegationRoles))
		for _, role := range n.delegationRoles {
			roles = append(roles, string(role))
		}
		if len(roles) == 0 {
			roles = []string{"S"}
		}
		sw := delegationprovisioning.SwitchesFromConfig(n.cfg)
		fs := delegationfirstprofile.Switches{
			DelegationPolicy: sw.DelegationPolicy, DelegationStatus: sw.DelegationStatus,
			DelegationIssuer: sw.DelegationIssuer, DelegationReceiver: sw.DelegationReceiver,
			DelegationClock: sw.DelegationClock, Protection: sw.Protection,
		}
		checkErr := delegationfirstprofile.CheckWithOptions(n.delegationPolicy, r, delegationfirstprofile.CheckOptions{
			Mode: "normal", NodeID: n.cfg.NodeID, Roles: roles, Protection: protection,
			Switches: fs, DataDir: n.dataDir, NodeKey: n.keys.Sign,
			ContainedRuleID: n.delegationContainedRule,
			StatusRuleID:    n.cfg.DelegationStatusRuleID, IssuerRuleID: n.cfg.DelegationIssuerRuleID,
		})
		if checkErr != nil {
			return nil, nil, nil, time.Time{}, fmt.Errorf("profile check failed: %v", checkErr)
		}
	}
	caller, cerr := delegationcaller.LoadRuleCallerKey(n.dataDir, n.cfg.NodeID, n.keys.Sign, policyPub, n.delegationPolicy, rule)
	if cerr != nil {
		return nil, nil, nil, time.Time{}, fmt.Errorf("caller activation verification failed: %v", cerr)
	}
	trusted, terr := n.admissionQueryTime()
	if terr != nil {
		return nil, nil, nil, time.Time{}, fmt.Errorf("clock is not synchronized: %v", terr)
	}
	return rule, caller, raw, trusted.Now.UTC(), nil
}

func (n *Node) apiProtectedSend(r *http.Request) (any, error) {
	var req localapi.ProtectedSendRequest
	if err := decodeLimit(r, &req, 256<<10); err != nil {
		return nil, err
	}
	if req.RequestID == "" || req.RuleID == "" {
		return nil, apiErr(localapi.CodeBadRequest, "rule_id and request_id are required")
	}
	if ids.ValidateUUIDv7(req.RequestID) != nil || req.RequestID != lowerASCII(req.RequestID) {
		return nil, apiErr(localapi.CodeBadRequest, "request_id must be a lowercase UUIDv7")
	}
	if req.DeadlineSeconds < 1 || req.DeadlineSeconds > 7*24*3600 {
		return nil, apiErr(localapi.CodeBadRequest, "deadline_seconds must be 1 to 604800")
	}
	if err := n.ensureDelegationIntents(); err != nil || n.delegationIntents == nil {
		return n.protectedSendRefused(req, "sender intent storage unavailable"), nil
	}
	// Authorization requires the rule's subject_agent, so resolve the rule
	// before deciding the principal's scope.
	if n.delegationPolicy == nil {
		return n.protectedSendRefused(req, "delegation policy unavailable"), nil
	}
	var ruleForAuth *delegationpolicy.Rule
	for i := range n.delegationPolicy.Rules {
		if n.delegationPolicy.Rules[i].RuleID == req.RuleID {
			ruleForAuth = &n.delegationPolicy.Rules[i]
			break
		}
	}
	if ruleForAuth == nil {
		return n.protectedSendRefused(req, "rule is not in the installed policy"), nil
	}
	if !n.protectedSendAuthorized(r, ruleForAuth) {
		return nil, apiErr(localapi.CodeAgentScope, "this bearer is not authorized for rule subject agent")
	}
	rule, caller, _, now, err := n.protectedSendSetup(req.RuleID)
	if err != nil {
		return n.protectedSendRefused(req, err.Error()), nil
	}
	policy := n.delegationPolicy
	policyRaw, err := jcs.Marshal(policy)
	if err != nil {
		return n.protectedSendRefused(req, "policy encoding unavailable"), nil
	}
	now = now.UTC().Truncate(time.Millisecond)
	deadline := now.Add(time.Duration(req.DeadlineSeconds) * time.Second)
	action, err := delegationsender.BuildAction(delegationsender.ActionInput{
		Domain: policy.Domain, RequestID: req.RequestID,
		SubjectNode: rule.SubjectNode, SubjectAgent: rule.SubjectAgent, RepresentedAgent: rule.RepresentedAgent,
		AudienceNode: rule.AudienceNode, DestinationNode: rule.AudienceNode, DestinationAgent: rule.DestinationAgent,
		Operation:  rule.Operation,
		Parameters: dx.Parameters{V: 1, Schema: "text", ContentType: dx.TextContentType},
	}, []byte(req.Text))
	if err != nil {
		return n.protectedSendRefused(req, "invalid protected send: "+err.Error()), nil
	}
	actionDigest, err := action.Digest()
	if err != nil {
		return n.protectedSendRefused(req, "action digest unavailable"), nil
	}
	logical, err := delegationintents.LogicalDigest(action, rule.RuleID)
	if err != nil {
		return n.protectedSendRefused(req, "logical digest unavailable"), nil
	}
	unlock := n.delegationIntents.LockRequestAndLogical(req.RequestID, logical)
	defer unlock()

	existing, lerr := n.delegationIntents.LookupByRequestID(req.RequestID)
	if lerr != nil {
		return nil, apiErr(localapi.CodeInternal, "intent journal unavailable")
	}
	b := delegationintents.Bindings{
		RequestID: req.RequestID, ActionDigest: actionDigest, Domain: policy.Domain, RuleID: rule.RuleID,
		Issuer: rule.Issuer, SubjectNode: rule.SubjectNode, SubjectAgent: rule.SubjectAgent,
		RepresentedAgent: rule.RepresentedAgent, AudienceNode: rule.AudienceNode,
		DestinationAgent: rule.DestinationAgent, Operation: rule.Operation, MessageKind: rule.MessageKind,
		Peer: rule.AudienceNode, FromAgent: rule.RepresentedAgent, ToAgent: rule.DestinationAgent,
		LogicalDigest: logical, MaxLifetimeSeconds: int(rule.MaxLifetimeSeconds),
	}
	if existing != nil {
		if delegationintents.BindingsConflict(existing, b) {
			return nil, apiErr(localapi.CodeRequestConflict, "request_conflict: request id is bound to a different request")
		}
		if existing.State != delegationintents.StateNotSent && existing.State != delegationintents.StateRefused {
			return protectedResponseFromIntent(existing), nil
		}
	}
	retry := existing != nil
	if err := n.delegationIntents.CheckExclusion(req.RequestID, logical, retry); err != nil {
		var re *delegationintents.RefusalError
		if errors.As(err, &re) {
			resp := n.protectedSendRefused(req, re.Code)
			resp.SupersededBy = re.Newer
			if existing != nil {
				resp.MsgID = existing.MsgID
				resp.Attempt = existing.Attempt
			}
			return resp, nil
		}
		return nil, apiErr(localapi.CodeInternal, "intent exclusion check failed")
	}
	attempt := 1
	msgID := ""
	if retry {
		msgID = existing.MsgID
		attempt, _, err = n.delegationIntents.StartRetry(req.RequestID, "operator_retry", deadline, b.MaxLifetimeSeconds)
		if err != nil {
			var re *delegationintents.RefusalError
			if errors.As(err, &re) {
				resp := n.protectedSendRefused(req, re.Code)
				resp.MsgID = existing.MsgID
				return resp, nil
			}
			return nil, apiErr(localapi.CodeInternal, "retry could not be recorded")
		}
	} else {
		msgID = ids.UUIDv7()
		if _, err := n.delegationIntents.StartNew(b, msgID, deadline); err != nil {
			return nil, apiErr(localapi.CodeInternal, "intent could not be recorded")
		}
	}
	// Build the issuance query and exchange, recording requested before the
	// issue request is sent (8.2 step 6).
	q, qerr := client.NewQuery(policy, rule, caller, *action, req.RequestID, "", now)
	if qerr != nil {
		_ = n.failProtectedAttempt(req.RequestID, attempt, qerr)
		i, _ := n.delegationIntents.LookupByRequestID(req.RequestID)
		return protectedResponseFromIntent(i), nil
	}
	clockFn := func() time.Time {
		tt, cerr := n.admissionQueryTime()
		if cerr != nil {
			return time.Time{}
		}
		return tt.Now.UTC()
	}
	hooks := &client.Hooks{BeforeIssue: func(ch *dx.IssueChallenge, chRaw []byte, reqMsg *dx.IssueRequest, reqRaw []byte, reqDigest string) error {
		chNotAfter, perr := ids.Parse(ch.NotAfter)
		if perr != nil || ids.Format(chNotAfter) != ch.NotAfter {
			return errors.New("challenge not_after is not canonical")
		}
		return n.delegationIntents.RecordRequested(req.RequestID, attempt, ch.Challenge,
			delegationintents.ReceiptDigest(chRaw), chNotAfter, reqDigest)
	}}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, ierr := n.issueDelegationCredentialWithHooks(ctx, rule.Issuer, q, caller, clockFn, hooks)
	if ierr != nil {
		if ferr := n.failProtectedAttempt(req.RequestID, attempt, ierr); ferr != nil {
			n.log.Error("protected intent failure not stored", "request_id", req.RequestID, "err", ferr.Error())
		}
		i, _ := n.delegationIntents.LookupByRequestID(req.RequestID)
		return protectedResponseFromIntent(i), nil
	}
	// Step 7: prepare and queue the durable outbox row under the reserved
	// msg_id, then append queued. Any failure reconciles the intent.
	now2, terr := n.admissionQueryTime()
	if terr != nil {
		return n.protectedStep7Failure(req.RequestID, msgID, fmt.Errorf("clock: %w", terr))
	}
	credNotAfter, perr := ids.Parse(res.Credential.NotAfter)
	if perr != nil {
		return n.protectedStep7Failure(req.RequestID, msgID, errors.New("credential not_after invalid"))
	}
	prepDeadline := deadline
	if prepDeadline.After(credNotAfter) {
		prepDeadline = credNotAfter
	}
	created := now2.Now.UTC().Truncate(time.Millisecond)
	if !prepDeadline.After(created) {
		return n.protectedStep7Failure(req.RequestID, msgID, errors.New("deadline passed before delivery"))
	}
	recipient, ok := n.rosterNode(rule.AudienceNode)
	if !ok {
		return n.protectedStep7Failure(req.RequestID, msgID, errors.New("audience node is not in roster"))
	}
	rcptKey, kerr := identity.ParseEncKey(recipient.EncKey)
	if kerr != nil {
		return n.protectedStep7Failure(req.RequestID, msgID, kerr)
	}
	signer, _, serr := n.signerFor(rule.RepresentedAgent)
	if serr != nil {
		return n.protectedStep7Failure(req.RequestID, msgID, serr)
	}
	var policyPub ed25519.PublicKey
	if pp, pkerr := n.cfg.PolicyPublicKey(); pkerr == nil {
		policyPub = pp
	}
	prepared, perr := delegationsender.Prepare(delegationsender.Request{
		LocalNode: n.cfg.NodeID, Action: *action, Data: []byte(req.Text),
		CredentialRaw: res.CredentialRaw, PolicyRaw: policyRaw, PolicyKey: policyPub,
		Caller: caller, MsgID: msgID, CreatedAt: ids.Format(created), Deadline: ids.Format(prepDeadline),
		RecipientKey: rcptKey, EnvelopeSigner: signer,
		Trusted: delegationclock.TrustedTime{Now: now2.Now.UTC(), Uncertainty: 0},
	})
	if perr != nil {
		return n.protectedStep7Failure(req.RequestID, msgID, perr)
	}
	if _, _, berr := n.enqueueProtectedOutbox(prepared); berr != nil {
		return n.protectedStep7Failure(req.RequestID, msgID, berr)
	}
	if err := n.delegationIntents.RecordQueued(req.RequestID, attempt,
		res.Credential.ID, prepared.CredentialDigest, credNotAfter); err != nil {
		return n.protectedStep7Failure(req.RequestID, msgID, err)
	}
	i, _ := n.delegationIntents.LookupByRequestID(req.RequestID)
	return protectedResponseFromIntent(i), nil
}

func lowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return ""
		}
	}
	return s
}

func (n *Node) protectedStep7Failure(requestID, msgID string, cause error) (any, error) {
	if n.delegationIntents != nil {
		if _, err := n.delegationIntents.ReconcileRow(msgID); err != nil {
			n.log.Error("protected step 7 reconciliation failed", "request_id", requestID, "err", err.Error())
		}
		if cur, err := n.delegationIntents.LookupByRequestID(requestID); err == nil && cur != nil &&
			(cur.State == delegationintents.StatePreparing || cur.State == delegationintents.StateRequested) {
			if cur.State == delegationintents.StatePreparing {
				_ = n.delegationIntents.RecordNotSent(requestID, cur.Attempt, cause.Error())
			} else {
				_ = n.delegationIntents.RecordIssuanceUnknown(requestID, cur.Attempt, cause.Error())
			}
		}
	}
	i, _ := n.delegationIntents.LookupByRequestID(requestID)
	if i != nil {
		resp := protectedResponseFromIntent(i)
		resp.Reason = cause.Error()
		return resp, nil
	}
	return nil, apiErr(localapi.CodeInternal, "protected send step 7 failed: %v", cause)
}

func (n *Node) failProtectedAttempt(requestID string, attempt int, cause error) error {
	if n.delegationIntents == nil {
		return errors.New("intent manager unavailable")
	}
	if errors.Is(cause, client.ErrRefused) {
		return n.delegationIntents.RecordRefused(requestID, attempt, "signed_revoked_refusal")
	}
	if errors.Is(cause, client.ErrNotSent) {
		return n.delegationIntents.RecordNotSent(requestID, attempt, cause.Error())
	}
	cur, err := n.delegationIntents.LookupByRequestID(requestID)
	if err != nil {
		return err
	}
	if cur != nil && cur.State == delegationintents.StateRequested {
		return n.delegationIntents.RecordIssuanceUnknown(requestID, attempt, cause.Error())
	}
	return n.delegationIntents.RecordNotSent(requestID, attempt, cause.Error())
}

func (n *Node) apiProtectedStatus(r *http.Request) (any, error) {
	q := r.URL.Query()
	reqID := q.Get("request_id")
	msgID := q.Get("msg_id")
	if (reqID == "") == (msgID == "") {
		return nil, apiErr(localapi.CodeNotFound, "no protected intent")
	}
	if err := n.ensureDelegationIntents(); err != nil || n.delegationIntents == nil {
		return nil, apiErr(localapi.CodeNotFound, "no protected intent")
	}
	var intent *delegationintents.Intent
	var err error
	if reqID != "" {
		intent, err = n.delegationIntents.LookupByRequestID(reqID)
	} else {
		intent, err = n.delegationIntents.LookupByMsgID(msgID)
	}
	if err != nil || intent == nil {
		return nil, apiErr(localapi.CodeNotFound, "no protected intent")
	}
	p := principalOf(r)
	if !p.IsOperator() {
		if p.Kind != agenttok.KindAgent || p.Actor() != intent.SubjectAgent ||
			(p.Node() != "" && p.Node() != n.cfg.NodeID) {
			return nil, apiErr(localapi.CodeNotFound, "no protected intent")
		}
	}
	resp := protectedResponseFromIntent(intent)
	resp.Reason = ""
	return resp, nil
}

// issueDelegationCredentialWithHooks mirrors issueDelegationCredentialClock
// with the BeforeIssue hook needed to record the requested intent entry.
func (n *Node) issueDelegationCredentialWithHooks(ctx context.Context, peerID string, q *dx.IssueQuery, caller ed25519.PrivateKey, clock func() time.Time, hooks *client.Hooks) (*client.Result, error) {
	if q == nil || n.delegationPolicy == nil || !n.policyRosterCurrent() || q.Action.SubjectNode != n.cfg.NodeID {
		return nil, fmt.Errorf("%w: %w: local subject or policy", client.ErrNotSent, client.ErrInvalid)
	}
	r, err := n.issuerRule(peerID, q.Domain, q.Issuer, q.RuleID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", client.ErrNotSent, client.ErrInvalid, err)
	}
	key, err := identity.ParseSignKey(r.IssuerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", client.ErrNotSent, client.ErrInvalid, err)
	}
	return client.IssueWithHooks(ctx, q, n.delegationPolicy, &r, caller, key, clock, n.issueTransport(peerID), hooks)
}
