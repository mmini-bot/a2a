package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"time"

	capcheck "github.com/mmini-bot/a2a/internal/delegationcapability"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func (n *Node) apiProtectedProbe(r *http.Request) (any, error) {
	if err := operatorOnly(r, "protected probe"); err != nil {
		return nil, err
	}
	var req localapi.ProtectedProbeRequest
	if err := decodeLimit(r, &req, 16<<10); err != nil {
		return nil, err
	}
	if req.RuleID == "" {
		return nil, apiErr(localapi.CodeBadRequest, "rule_id is required")
	}
	out := localapi.ProtectedProbeResponse{RuleID: req.RuleID}
	diag := func(code, msg string) {
		out.Diagnostics = append(out.Diagnostics, localapi.ProtectedProbeDiagnostic{Code: code, Message: msg})
		out.Qualified = false
	}
	mode, _, merr := n.currentDelegationMode()
	if merr != nil || (mode != "" && mode != "unprovisioned" && mode != "normal") {
		diag("refusal", "protected probe requires normal mode")
		return out, nil
	}
	if n.delegationPolicy == nil || !n.policyRosterCurrent() {
		diag("no_capability", "no capability: delegation policy is unavailable or stale")
		return out, nil
	}
	var foundRule *probeRule
	for i := range n.delegationPolicy.Rules {
		r := &n.delegationPolicy.Rules[i]
		if r.RuleID != req.RuleID {
			continue
		}
		foundRule = &probeRule{RuleID: r.RuleID, Enabled: r.Enabled, Issuer: r.Issuer,
			SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent, RepresentedAgent: r.RepresentedAgent,
			AudienceNode: r.AudienceNode, DestinationAgent: r.DestinationAgent,
			Operation: r.Operation, MessageKind: r.MessageKind, Freshness: r.Freshness}
		break
	}
	if foundRule == nil || !foundRule.Enabled || foundRule.SubjectNode != n.cfg.NodeID {
		diag("refusal", "refusal: rule is not enabled for this subject node")
		return out, nil
	}
	out.Issuer = foundRule.Issuer
	out.AudienceNode = foundRule.AudienceNode
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	// Exercise issuer reachability first. This is a signed transport probe
	// only; it creates no business state.
	if foundRule.Issuer != "" && foundRule.Issuer != n.cfg.NodeID {
		peer, ok := n.peer(foundRule.Issuer)
		if !ok {
			diag("unreachable_issuer", "unreachable issuer: no peer record for "+foundRule.Issuer)
			return out, nil
		}
		if _, err := n.call(ctx, peer, http.MethodPost, "/v1/probe", []byte("{}")); err != nil {
			diag("unreachable_issuer", "unreachable issuer "+foundRule.Issuer+": "+err.Error())
			return out, nil
		}
	}
	trusted, terr := n.admissionQueryTime()
	if terr != nil {
		diag("refusal", "refusal: clock is not synchronized")
		return out, nil
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		diag("refusal", "refusal: nonce generation failed")
		return out, nil
	}
	policy := n.delegationPolicy
	pd, derr := policy.Digest()
	if derr != nil {
		diag("no_capability", "no capability: policy digest unavailable")
		return out, nil
	}
	q := &dx.CapabilityQuery{
		V: dx.Version, Type: dx.CapabilityQueryType, Domain: policy.Domain,
		From: n.cfg.NodeID, To: foundRule.AudienceNode, Challenge: hex.EncodeToString(nonce[:]),
		SubjectAgent: foundRule.SubjectAgent, RepresentedAgent: foundRule.RepresentedAgent,
		DestinationAgent: foundRule.DestinationAgent, Operation: foundRule.Operation,
		MessageKind: foundRule.MessageKind, CreatedAt: ids.Format(trusted.Now),
	}
	want := capcheck.Requirement{Protection: dx.ProtectionRequiredFresh, Freshness: foundRule.Freshness,
		ProtocolVersion: 1, CredentialVersion: 2}
	if foundRule.Freshness == "bounded" {
		want.Protection = dx.ProtectionRequiredBounded
	}
	if foundRule.AudienceNode != n.cfg.NodeID {
		if _, ok := n.peer(foundRule.AudienceNode); !ok {
			diag("unreachable_peer", "unreachable peer: no peer record for "+foundRule.AudienceNode)
			return out, nil
		}
	}
	raw, _, ferr := n.fetchDelegationCapability(ctx, foundRule.AudienceNode, q)
	if ferr != nil {
		code, msg := capabilityFailureDiagnostic(foundRule.AudienceNode, ferr)
		diag(code, msg)
		return out, nil
	}
	pub, kerr := n.signKey(foundRule.AudienceNode)
	if kerr != nil {
		diag("refusal", "refusal: audience node is not in the roster")
		return out, nil
	}
	trusted, terr = n.admissionQueryTime()
	if terr != nil {
		diag("refusal", "refusal: clock is not synchronized")
		return out, nil
	}
	heads := capcheck.Heads{RosterSeq: policy.RosterSeq, RosterDigest: policy.RosterDigest,
		PolicySeq: policy.Seq, PolicyDigest: pd}
	acc, qerr := capcheck.Qualify(capcheck.QualifyRequest{
		Trusted: trusted, Query: q, ResponseRaw: raw, ReceiverKey: pub,
		ExpectedReceiver: foundRule.AudienceNode, ExpectedRequester: n.cfg.NodeID,
		Requirement: want, Heads: heads,
	})
	if qerr != nil {
		switch {
		case errors.Is(qerr, capcheck.ErrUnprotected), errors.Is(qerr, capcheck.ErrProtectionMismatch),
			errors.Is(qerr, capcheck.ErrUnsupported), errors.Is(qerr, capcheck.ErrNotEligible):
			diag("no_capability", "no capability: "+qerr.Error())
		default:
			diag("refusal", "refusal: "+qerr.Error())
		}
		return out, nil
	}
	out.Qualified = true
	out.Protection = acc.Requirement.Protection
	out.Freshness = []string{acc.Requirement.Freshness}
	out.ProtocolVersions = []int64{acc.Requirement.ProtocolVersion}
	out.CredentialVersions = []int64{acc.Requirement.CredentialVersion}
	return out, nil
}

type probeRule struct {
	RuleID, Issuer, SubjectNode, SubjectAgent, RepresentedAgent string
	AudienceNode, DestinationAgent, Operation, MessageKind      string
	Freshness                                                   string
	Enabled                                                     bool
}

// capabilityFailureDiagnostic classifies a capability fetch failure by typed
// error chain, never by error-message substrings. A peer that answered and
// refused (or failed the capability exchange) is a refusal; a peer that could
// not be reached or produced no response is unreachable_peer; anything else
// that failed the capability exchange is no_capability.
func capabilityFailureDiagnostic(peer string, err error) (string, string) {
	var denied *deniedError
	var signed *signedRefusalError
	var busy *busyError
	var quota *quotaRefusal
	var service *serviceError
	var notSent *notSentError
	var backedOff *backedOffError
	var netErr net.Error
	switch {
	case errors.As(err, &denied), errors.As(err, &signed), errors.As(err, &busy),
		errors.As(err, &quota), errors.As(err, &service):
		return "refusal", "refusal by " + peer + ": " + err.Error()
	case errors.As(err, &notSent), errors.As(err, &backedOff),
		errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled),
		errors.As(err, &netErr):
		return "unreachable_peer", "unreachable peer " + peer + ": " + err.Error()
	default:
		return "no_capability", "no capability from " + peer + ": " + err.Error()
	}
}
