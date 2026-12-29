// Package delegationsender prepares one sender-side protected envelope for a
// delegated operation (Stage 4.1, sections 3.6, 3.8 and 3.12).
//
// Prepare builds the protected plaintext from the action, application bytes,
// issued credential and a fresh caller proof, seals it to the receiver and
// signs the outer delegation.protected envelope. It performs no network
// exchange, writes no durable state and does not queue or transmit anything.
// Callers remain responsible for the authenticated capability exchange, for
// selecting the envelope signing key that the roster and local configuration
// authorize for the represented agent, for durable identifier bindings and
// for delivery.
package delegationsender

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpayload"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// ProtectedContentType is the encrypted payload content type of section 3.12.
const ProtectedContentType = "application/vnd.a2a.delegation.v1+json"

var (
	ErrInvalid = errors.New("invalid protected sender input")
	ErrBinding = errors.New("protected sender binding mismatch")
	ErrPolicy  = errors.New("invalid or mismatched sender policy")
	ErrRule    = errors.New("no matching enabled delegation rule")
	ErrKey     = errors.New("invalid or unauthorized delegation key")
	ErrTime    = errors.New("invalid protected sender time")
)

// ActionInput describes one logical protected operation and its application
// bytes. MessageKind is derived from Operation.
type ActionInput struct {
	Domain, RequestID                               string
	SubjectNode, SubjectAgent, RepresentedAgent     string
	AudienceNode, DestinationNode, DestinationAgent string
	Operation                                       string
	Parameters                                      delegationexchange.Parameters
}

var operationKinds = map[string]string{
	"send.text":  "msg.text",
	"send.task":  "msg.task",
	"send.reply": "msg.reply",
}

func digest(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func uuid(s string) bool { return ids.ValidateUUIDv7(s) == nil && lower(s) }

func lower(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return false
		}
	}
	return true
}

// checkData enforces the application payload rules of section 3.6.
func checkData(data []byte) error {
	if len(data) == 0 || len(data) > delegationpayload.MaxDataBytes || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return fmt.Errorf("%w: application payload must be 1 to %d bytes of UTF-8 without zero bytes", ErrInvalid, delegationpayload.MaxDataBytes)
	}
	return nil
}

// BuildAction constructs the immutable action for data and validates it with
// the strict action parser. The payload digest covers the exact bytes.
func BuildAction(in ActionInput, data []byte) (*delegationexchange.Action, error) {
	if err := checkData(data); err != nil {
		return nil, err
	}
	kind, ok := operationKinds[in.Operation]
	if !ok {
		return nil, fmt.Errorf("%w: operation outside the v1 vocabulary", ErrInvalid)
	}
	params := in.Parameters
	if params.CorrelationID != nil {
		c := *params.CorrelationID
		params.CorrelationID = &c
	}
	a := &delegationexchange.Action{
		V: 1, Type: delegationexchange.ActionType, Domain: in.Domain,
		RequestID: in.RequestID, IdempotencyKey: in.RequestID,
		SubjectNode: in.SubjectNode, SubjectAgent: in.SubjectAgent, RepresentedAgent: in.RepresentedAgent,
		AudienceNode: in.AudienceNode, DestinationNode: in.DestinationNode, DestinationAgent: in.DestinationAgent,
		Operation: in.Operation, MessageKind: kind, PayloadDigest: digest(data), Parameters: params,
	}
	raw, err := jcs.Marshal(a)
	if err != nil {
		return nil, fmt.Errorf("%w: action: %v", ErrInvalid, err)
	}
	parsed, err := delegationexchange.ParseAction(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: action: %v", ErrInvalid, err)
	}
	return parsed, nil
}

// Request carries everything needed to prepare one protected envelope.
// Empty MsgID or ProofID requests a freshly generated UUIDv7.
type Request struct {
	// LocalNode is the originating node preparing the envelope.
	LocalNode string
	Action    delegationexchange.Action
	Data      []byte

	CredentialRaw []byte
	PolicyRaw     []byte
	PolicyKey     ed25519.PublicKey

	// Caller signs the proof of possession.
	Caller ed25519.PrivateKey

	MsgID, ProofID      string
	CreatedAt, Deadline string

	// RecipientKey is the receiver's roster X25519 key.
	RecipientKey *ecdh.PublicKey
	// EnvelopeSigner is the key authorized to sign envelopes for the
	// represented agent.
	EnvelopeSigner ed25519.PrivateKey

	Trusted delegationclock.TrustedTime
}

// Prepared is the immutable result of Prepare. Envelope is the complete
// signed outer envelope. Treat all fields as read-only.
type Prepared struct {
	Envelope         json.RawMessage
	Plaintext        []byte
	ProofRaw         []byte
	Action           *delegationexchange.Action
	Credential       *credential.CredentialV2
	Proof            *delegationpayload.Proof
	Rule             *delegationpolicy.Rule
	ActionDigest     string
	CredentialDigest string
	CredentialRaw    []byte
	EnvelopeDigest   string
	MsgID            string
	ProofID          string
}

func canonicalPrivate(k ed25519.PrivateKey) bool {
	return len(k) == ed25519.PrivateKeySize && k.Equal(ed25519.NewKeyFromSeed(k.Seed()))
}

func newID() (string, error) {
	// ids.UUIDv7 panics when the random source fails; recover into an error so
	// preparation fails closed instead.
	var id string
	var err error
	func() {
		defer func() {
			if recover() != nil {
				err = fmt.Errorf("%w: identifier generation failed", ErrInvalid)
			}
		}()
		id = ids.UUIDv7()
	}()
	return id, err
}

// Prepare assembles, binds, seals and signs one protected envelope.
func Prepare(req Request) (*Prepared, error) {
	if !identity.ValidNodeID(req.LocalNode) {
		return nil, fmt.Errorf("%w: local node", ErrInvalid)
	}
	if err := checkData(req.Data); err != nil {
		return nil, err
	}
	actionRaw, err := jcs.Marshal(req.Action)
	if err != nil {
		return nil, fmt.Errorf("%w: action: %v", ErrInvalid, err)
	}
	action, err := delegationexchange.ParseAction(actionRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: action: %v", ErrInvalid, err)
	}
	if action.PayloadDigest != digest(req.Data) {
		return nil, fmt.Errorf("%w: payload digest", ErrBinding)
	}
	if action.SubjectNode != req.LocalNode {
		return nil, fmt.Errorf("%w: subject node is not the local node", ErrBinding)
	}
	actionDigest, err := action.Digest()
	if err != nil {
		return nil, fmt.Errorf("%w: action: %v", ErrInvalid, err)
	}

	policy, err := delegationpolicy.Verify(req.PolicyRaw, req.PolicyKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	policyDigest, err := policy.Digest()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	cred, err := credential.ParseV2(req.CredentialRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: credential: %v", ErrInvalid, err)
	}
	rule, err := matchRule(policy, cred, action)
	if err != nil {
		return nil, err
	}
	issuerKey, err := identity.ParseSignKey(rule.IssuerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: issuer key", ErrKey)
	}
	if _, err = credential.VerifyV2(req.CredentialRaw, issuerKey); err != nil {
		return nil, fmt.Errorf("%w: issuer: %v", ErrKey, err)
	}
	callerKey, err := identity.ParseSignKey(rule.CallerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: caller key", ErrKey)
	}
	if !canonicalPrivate(req.Caller) || !callerKey.Equal(req.Caller.Public()) ||
		cred.CallerKID != identity.Fingerprint(callerKey) {
		return nil, fmt.Errorf("%w: caller key", ErrKey)
	}
	if err = bindCredential(policy, policyDigest, cred, action, actionDigest); err != nil {
		return nil, err
	}
	if err = checkTime(req, policy, rule, cred); err != nil {
		return nil, err
	}

	msgID := req.MsgID
	if msgID == "" {
		if msgID, err = newID(); err != nil {
			return nil, err
		}
	}
	proofID := req.ProofID
	if proofID == "" {
		if proofID, err = newID(); err != nil {
			return nil, err
		}
	}
	if !uuid(msgID) || !uuid(proofID) || msgID == action.RequestID {
		return nil, fmt.Errorf("%w: message or proof identifier", ErrInvalid)
	}

	signedCred, err := jcs.Transform(req.CredentialRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: credential: %v", ErrInvalid, err)
	}
	credDigest := digest(signedCred)
	proof := &delegationpayload.Proof{
		V: 1, Type: delegationpayload.ProofType, Domain: cred.Domain, CallerKID: cred.CallerKID,
		SubjectNode: cred.SubjectNode, SubjectAgent: cred.SubjectAgent, RepresentedAgent: cred.RepresentedAgent,
		AudienceNode: cred.AudienceNode, CredentialDigest: credDigest, ActionDigest: actionDigest,
		RequestID: action.RequestID, MsgID: msgID, IdempotencyKey: action.RequestID, ProofID: proofID,
		CreatedAt: req.CreatedAt, Deadline: req.Deadline,
	}
	proofRaw, err := delegationpayload.SignProof(proof, req.Caller)
	if err != nil {
		return nil, fmt.Errorf("%w: proof: %v", ErrInvalid, err)
	}

	plain, err := jcs.Marshal(map[string]any{
		"v": 1, "type": delegationpayload.ProtectedType,
		"action":     json.RawMessage(actionRaw),
		"data":       base64.StdEncoding.EncodeToString(req.Data),
		"credential": json.RawMessage(signedCred),
		"proof":      json.RawMessage(proofRaw),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: protected plaintext: %v", ErrInvalid, err)
	}
	if len(plain) > delegationpayload.MaxProtectedBytes {
		return nil, fmt.Errorf("%w: protected plaintext size", ErrInvalid)
	}
	protected, err := delegationpayload.VerifyProtected(plain, callerKey, issuerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: protected plaintext: %v", ErrInvalid, err)
	}

	if req.RecipientKey == nil || !canonicalPrivate(req.EnvelopeSigner) {
		return nil, fmt.Errorf("%w: recipient key or envelope signer", ErrInvalid)
	}
	sealed, err := envelope.Seal(plain, ProtectedContentType, req.RecipientKey, identity.Fingerprint(req.RecipientKey.Bytes()))
	if err != nil {
		return nil, fmt.Errorf("%w: seal: %v", ErrInvalid, err)
	}
	signerPub := req.EnvelopeSigner.Public().(ed25519.PublicKey)
	e := &envelope.Envelope{
		V: envelope.Version, MsgID: msgID,
		From: cred.SubjectNode, FromAgent: cred.RepresentedAgent,
		To: cred.AudienceNode, ToAgent: cred.DestinationAgent,
		Kind: envelope.KindProtected, IdempotencyKey: cred.RequestID,
		CreatedAt: proof.CreatedAt, Deadline: proof.Deadline,
		RosterSeq: cred.RosterSeq, Payload: sealed, PayloadHash: envelope.PayloadHash(plain),
		KeyID: identity.Fingerprint(signerPub),
	}
	if action.Parameters.Schema == "reply" {
		e.InReplyTo = action.Parameters.InReplyTo
		if action.Parameters.CorrelationID != nil {
			e.CorrelationID = *action.Parameters.CorrelationID
		}
	}
	raw, err := envelope.Sign(e, req.EnvelopeSigner)
	if err != nil {
		return nil, fmt.Errorf("%w: envelope: %v", ErrInvalid, err)
	}
	if err = envelope.ValidateProtectedOuter(raw); err != nil {
		return nil, fmt.Errorf("%w: outer envelope: %v", ErrInvalid, err)
	}
	if err = envelope.VerifySignature(raw, signerPub); err != nil {
		return nil, fmt.Errorf("%w: outer envelope: %v", ErrInvalid, err)
	}
	binding := delegationpayload.EnvelopeBinding{
		MsgID: e.MsgID, From: e.From, FromAgent: e.FromAgent, To: e.To, ToAgent: e.ToAgent,
		IdempotencyKey: e.IdempotencyKey, CreatedAt: e.CreatedAt, Deadline: e.Deadline, RosterSeq: e.RosterSeq,
	}
	if e.InReplyTo != "" {
		v := e.InReplyTo
		binding.InReplyTo = &v
	}
	if e.CorrelationID != "" {
		v := e.CorrelationID
		binding.CorrelationID = &v
	}
	if err = delegationpayload.CheckEnvelope(protected, binding); err != nil {
		return nil, fmt.Errorf("%w: outer envelope: %v", ErrBinding, err)
	}
	doc, err := jcs.Transform(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: outer envelope: %v", ErrInvalid, err)
	}
	return &Prepared{
		Envelope: bytes.Clone(raw), Plaintext: plain, ProofRaw: proofRaw,
		Action: action, Credential: cred, Proof: protected.Proof, Rule: rule,
		ActionDigest: actionDigest, CredentialDigest: credDigest, CredentialRaw: bytes.Clone(req.CredentialRaw),
		EnvelopeDigest: digest(doc), MsgID: msgID, ProofID: proofID,
	}, nil
}

// matchRule selects the single enabled rule named by the credential and
// requires the action tuple to be authorized by it.
func matchRule(p *delegationpolicy.Policy, c *credential.CredentialV2, a *delegationexchange.Action) (*delegationpolicy.Rule, error) {
	var rule *delegationpolicy.Rule
	for i := range p.Rules {
		if r := &p.Rules[i]; r.RuleID == c.RuleID && r.Issuer == c.Issuer {
			rule = r
			break
		}
	}
	if rule == nil || !rule.Enabled {
		return nil, ErrRule
	}
	if rule.SubjectNode != a.SubjectNode || rule.SubjectAgent != a.SubjectAgent ||
		rule.RepresentedAgent != a.RepresentedAgent || rule.AudienceNode != a.AudienceNode ||
		rule.DestinationAgent != a.DestinationAgent || rule.Operation != a.Operation ||
		rule.MessageKind != a.MessageKind {
		return nil, fmt.Errorf("%w: action outside rule", ErrRule)
	}
	if rule.Freshness == "bounded" && a.Operation != "send.text" {
		return nil, fmt.Errorf("%w: bounded freshness is limited to send.text", ErrRule)
	}
	if rule.Freshness != "fresh" && rule.Freshness != "bounded" {
		return nil, fmt.Errorf("%w: freshness", ErrRule)
	}
	return rule, nil
}

func bindCredential(p *delegationpolicy.Policy, pd string, c *credential.CredentialV2, a *delegationexchange.Action, ad string) error {
	if c.ActionDigest != ad ||
		c.Domain != p.Domain || a.Domain != p.Domain ||
		c.PolicySeq != uint64(p.Seq) || c.PolicyDigest != pd ||
		c.RosterSeq != uint64(p.RosterSeq) || c.RosterDigest != p.RosterDigest ||
		c.SubjectNode != a.SubjectNode || c.SubjectAgent != a.SubjectAgent ||
		c.RepresentedAgent != a.RepresentedAgent || c.AudienceNode != a.AudienceNode ||
		c.DestinationNode != a.DestinationNode || c.DestinationAgent != a.DestinationAgent ||
		c.Operation != a.Operation || c.MessageKind != a.MessageKind ||
		c.RequestID != a.RequestID {
		return ErrBinding
	}
	return nil
}

func checkTime(req Request, p *delegationpolicy.Policy, rule *delegationpolicy.Rule, c *credential.CredentialV2) error {
	issued, e1 := ids.Parse(c.IssuedAt)
	start, e2 := ids.Parse(c.NotBefore)
	end, e3 := ids.Parse(c.NotAfter)
	policyEnd, e4 := ids.Parse(p.NotAfter)
	policyIssued, e5 := ids.Parse(p.IssuedAt)
	created, e6 := ids.Parse(req.CreatedAt)
	deadline, e7 := ids.Parse(req.Deadline)
	for _, err := range []error{e1, e2, e3, e4, e5, e6, e7} {
		if err != nil {
			return fmt.Errorf("%w: %v", ErrTime, err)
		}
	}
	if ids.Format(created) != req.CreatedAt || ids.Format(deadline) != req.Deadline {
		return fmt.Errorf("%w: noncanonical proof time", ErrTime)
	}
	t := req.Trusted
	checks := []error{
		t.CheckPolicy(policyEnd),
		t.CheckIssuancePlausible(policyIssued),
		t.CheckCredentialWindowWithPolicy(issued, start, end, policyEnd, time.Duration(rule.MaxLifetimeSeconds)*time.Second),
		t.CheckIssuancePlausible(issued),
		t.CheckProof(created, deadline, start, end),
	}
	for _, err := range checks {
		if err != nil {
			return fmt.Errorf("%w: %w", ErrTime, err)
		}
	}
	return nil
}
