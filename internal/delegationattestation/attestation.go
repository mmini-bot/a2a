// Package delegationattestation defines the S/R admission attestation documents
// of Stage 4.1 sections 8.5 and 8.6: the node-signed S request, receiver-side
// request verification and attestation signing, and the pure S-side verifier
// used by tests now and by send --resolve in slice 11.
package delegationattestation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

const (
	Version             = 1
	RequestType         = "delegation.admission.attestation_request"
	AttestationType     = "delegation.admission.attestation"
	RequestSignDomain   = "delegation-admission-attestation-request-v1"
	AttestationDomain   = "delegation-admission-attestation-v1"
	MaxRequestBytes     = 64 << 10
	MaxAttestationBytes = 16 << 10
	EmptyJournalDigest  = delegationadmission.EmptyJournalDigest
)

var (
	ErrInvalid = errors.New("invalid delegation admission attestation")
	ErrHistory = delegationadmission.ErrHistoryIncomplete
	digestRE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	nonceRE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reasonRE   = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func digestBytes(raw []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
}

// ReceiptDigest returns the "sha256:" digest of the raw receiver-signed
// admission receipt bytes.
func ReceiptDigest(raw []byte) string { return digestBytes(raw) }

func validText(s string, max int) bool {
	return s != "" && len(s) <= max && strings.IndexFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r < 0x20 || r == 0x7f
	}) < 0
}

func validRuleID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}

func validUUIDv7(s string) bool {
	return ids.ValidateUUIDv7(s) == nil && strings.ToLower(s) == s
}

func canonicalTime(s string) (time.Time, error) {
	t, err := ids.Parse(s)
	if err != nil || ids.Format(t) != s {
		return time.Time{}, errors.New("noncanonical time")
	}
	return t, nil
}

func decodeSig(s string) ([]byte, error) {
	if len(s) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return nil, errors.New("signature length")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(b) != s {
		return nil, errors.New("signature encoding")
	}
	return b, nil
}

// Request is the node-signed admission attestation request written by S.
type Request struct {
	V            int             `json:"v"`
	Type         string          `json:"type"`
	Domain       string          `json:"domain"`
	SubjectNode  string          `json:"subject_node"`
	AudienceNode string          `json:"audience_node"`
	RequestID    string          `json:"request_id"`
	MsgID        string          `json:"msg_id"`
	RuleID       string          `json:"rule_id"`
	ActionDigest string          `json:"action_digest"`
	Nonce        string          `json:"nonce"`
	Credential   json.RawMessage `json:"credential"`
	Sig          string          `json:"sig"`
}

var requestMembers = []string{"v", "type", "domain", "subject_node", "audience_node",
	"request_id", "msg_id", "rule_id", "action_digest", "nonce", "credential", "sig"}

func (r *Request) validateFields() error {
	if r == nil || r.V != Version || r.Type != RequestType {
		return invalid("request header")
	}
	if !validText(r.Domain, 128) {
		return invalid("request domain")
	}
	if !identity.ValidNodeID(r.SubjectNode) || !identity.ValidNodeID(r.AudienceNode) {
		return invalid("request node")
	}
	if !validUUIDv7(r.RequestID) || !validUUIDv7(r.MsgID) || r.RequestID == r.MsgID {
		return invalid("request identifiers")
	}
	if !validRuleID(r.RuleID) {
		return invalid("request rule_id")
	}
	if !digestRE.MatchString(r.ActionDigest) {
		return invalid("request action_digest")
	}
	if !nonceRE.MatchString(r.Nonce) {
		return invalid("request nonce")
	}
	if len(r.Credential) == 0 || len(r.Credential) > 8<<10 {
		return invalid("request credential size")
	}
	if _, err := credential.ParseV2(r.Credential); err != nil {
		return invalid("request credential is invalid")
	}
	return nil
}

func (r *Request) unsigned() ([]byte, error) {
	if err := r.validateFields(); err != nil {
		return nil, err
	}
	u := *r
	u.Sig = ""
	body, err := jcs.Marshal(&u)
	if err != nil {
		return nil, invalid("request encoding: %v", err)
	}
	return body, nil
}

// SignRequest signs a complete request with the subject node key and returns
// its canonical JCS bytes.
func SignRequest(r *Request, nodePriv ed25519.PrivateKey) ([]byte, error) {
	if r == nil || len(nodePriv) != ed25519.PrivateKeySize {
		return nil, invalid("request and node key are required")
	}
	body, err := r.unsigned()
	if err != nil {
		return nil, err
	}
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(nodePriv, append([]byte(RequestSignDomain+"\n"), body...)))
	raw, err := jcs.Marshal(r)
	if err != nil {
		return nil, invalid("request encoding: %v", err)
	}
	if len(raw) > MaxRequestBytes {
		return nil, invalid("request size")
	}
	return raw, nil
}

func strictMembers(raw []byte, names []string) error {
	if len(raw) > MaxRequestBytes {
		return invalid("size")
	}
	v, err := jcs.Decode(raw)
	obj, ok := v.(map[string]any)
	if err != nil || !ok || len(obj) != len(names) {
		return invalid("member set")
	}
	for _, name := range names {
		if obj[name] == nil {
			return invalid("missing member %s", name)
		}
	}
	return nil
}

// ParseRequest decodes a canonical request and checks its structure and
// signature encoding without authenticating the node signature.
func ParseRequest(raw []byte) (*Request, error) {
	if len(raw) > MaxRequestBytes {
		return nil, invalid("request size")
	}
	if err := strictMembers(raw, requestMembers); err != nil {
		return nil, invalid("request %v", err)
	}
	var r Request
	if err := jcs.Unmarshal(raw, &r); err != nil {
		return nil, invalid("request JSON is invalid")
	}
	canon, err := jcs.Marshal(&r)
	if err != nil || !bytes.Equal(canon, raw) {
		return nil, invalid("request is not canonical JCS")
	}
	if err := r.validateFields(); err != nil {
		return nil, err
	}
	if _, err := decodeSig(r.Sig); err != nil {
		return nil, invalid("request signature: %v", err)
	}
	return &r, nil
}

// VerifyRequest authenticates the node signature under nodePub.
func VerifyRequest(raw []byte, nodePub ed25519.PublicKey) (*Request, error) {
	if len(nodePub) != ed25519.PublicKeySize {
		return nil, invalid("node public key is required")
	}
	r, err := ParseRequest(raw)
	if err != nil {
		return nil, err
	}
	body, err := r.unsigned()
	if err != nil {
		return nil, err
	}
	sig, err := decodeSig(r.Sig)
	if err != nil || !ed25519.Verify(nodePub, append([]byte(RequestSignDomain+"\n"), body...), sig) {
		return nil, invalid("request node signature failed")
	}
	return r, nil
}

// VerifiedRequest is S's authenticated request together with the credential
// authenticated under the historical rule and the request digest.
type VerifiedRequest struct {
	Request          *Request
	Credential       *credential.CredentialV2
	CredentialRaw    []byte
	CredentialDigest string
	Rule             *delegationpolicy.Rule
	RulePolicy       *delegationpolicy.Policy
	RequestDigest    string
	NotAfter         time.Time
}

// VerifyRequestForReceiver authenticates S's request against the roster,
// verifies the embedded issuer credential under the rule's issuer key at its
// policy_seq in R's policy history, and checks every request binding.
func VerifyRequestForReceiver(raw []byte, localNode string, r *roster.Roster,
	currentPolicy *delegationpolicy.Policy, policyAt func(int64) (*delegationpolicy.Policy, error)) (*VerifiedRequest, error) {
	if r == nil || !identity.ValidNodeID(localNode) || currentPolicy == nil || policyAt == nil {
		return nil, invalid("receiver context is incomplete")
	}
	// The signature key is the subject node's roster signing key; parse the
	// request first to learn which node that is.
	if len(raw) > MaxRequestBytes {
		return nil, invalid("request size")
	}
	// Parse structure without trusting anything.
	var probe Request
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, invalid("request JSON")
	}
	subjectNode := probe.SubjectNode
	rn, ok := r.Lookup(subjectNode)
	if !ok {
		return nil, invalid("request subject node is not in the roster")
	}
	nodePub, err := identity.ParseSignKey(rn.SignKey)
	if err != nil {
		return nil, invalid("roster subject sign key")
	}
	req, err := VerifyRequest(raw, nodePub)
	if err != nil {
		return nil, err
	}
	if req.SubjectNode != subjectNode {
		return nil, invalid("request subject node")
	}
	if req.AudienceNode != localNode {
		return nil, invalid("request audience is not the local receiver")
	}
	credRaw := append([]byte(nil), req.Credential...)
	credCanon, err := jcs.Transform(credRaw)
	if err != nil || !bytes.Equal(credCanon, credRaw) {
		return nil, invalid("credential is not canonical")
	}
	parsedCred, err := credential.ParseV2(credRaw)
	if err != nil {
		return nil, invalid("credential is invalid")
	}
	if parsedCred.PolicySeq == 0 || parsedCred.PolicySeq >= 1<<53 {
		return nil, invalid("credential policy sequence")
	}
	piece, err := policyAt(int64(parsedCred.PolicySeq))
	if err != nil {
		return nil, fmt.Errorf("%w: policy history: %v", ErrHistory, err)
	}
	if piece == nil {
		return nil, invalid("credential policy_seq is absent from receiver policy history")
	}
	if piece.Domain != parsedCred.Domain || piece.Seq != int64(parsedCred.PolicySeq) {
		return nil, invalid("credential policy binding")
	}
	pieceDigest, err := piece.Digest()
	if err != nil || pieceDigest != parsedCred.PolicyDigest {
		return nil, invalid("credential policy digest")
	}
	if int64(currentPolicy.Seq) < piece.Seq || currentPolicy.Domain != piece.Domain {
		return nil, invalid("receiver current policy is behind the credential")
	}
	var rule *delegationpolicy.Rule
	for i := range piece.Rules {
		if piece.Rules[i].RuleID == parsedCred.RuleID {
			rule = &piece.Rules[i]
			break
		}
	}
	if rule == nil || !rule.Enabled {
		return nil, invalid("credential rule is not enabled at its policy sequence")
	}
	issuerPub, err := identity.ParseSignKey(rule.IssuerKey)
	if err != nil || identity.Fingerprint(issuerPub) != parsedCred.IssuerKID {
		return nil, invalid("credential issuer key does not match rule at policy_seq")
	}
	cred, err := credential.VerifyV2(credRaw, issuerPub)
	if err != nil {
		return nil, invalid("credential signature is invalid")
	}
	if cred.PolicySeq != parsedCred.PolicySeq || cred.PolicyDigest != parsedCred.PolicyDigest ||
		cred.RuleID != rule.RuleID || cred.Issuer != rule.Issuer ||
		cred.SubjectNode != rule.SubjectNode || cred.SubjectAgent != rule.SubjectAgent ||
		cred.RepresentedAgent != rule.RepresentedAgent || cred.AudienceNode != rule.AudienceNode ||
		cred.DestinationNode != rule.AudienceNode || cred.DestinationAgent != rule.DestinationAgent ||
		cred.Operation != rule.Operation || cred.MessageKind != rule.MessageKind {
		return nil, invalid("credential does not match its historical rule")
	}
	if cred.Domain != req.Domain || cred.RequestID != req.RequestID || cred.ActionDigest != req.ActionDigest ||
		cred.RuleID != req.RuleID || cred.SubjectNode != req.SubjectNode ||
		cred.AudienceNode != req.AudienceNode {
		return nil, invalid("request does not match credential")
	}
	callerPub, err := identity.ParseSignKey(rule.CallerKey)
	if err != nil || identity.Fingerprint(callerPub) != cred.CallerKID {
		return nil, invalid("credential caller key")
	}
	if cred.RosterSeq != uint64(piece.RosterSeq) || cred.RosterDigest != piece.RosterDigest {
		return nil, invalid("credential roster binding")
	}
	notAfter, err := canonicalTime(cred.NotAfter)
	if err != nil {
		return nil, invalid("credential not_after")
	}
	issuedAt, err := canonicalTime(cred.IssuedAt)
	if err != nil {
		return nil, invalid("credential issued_at")
	}
	notBefore, err := canonicalTime(cred.NotBefore)
	if err != nil {
		return nil, invalid("credential not_before")
	}
	policyNotAfter, err := canonicalTime(piece.NotAfter)
	if err != nil {
		return nil, invalid("policy not_after")
	}
	if notBefore.Before(issuedAt) || !notBefore.Before(notAfter) || notAfter.After(policyNotAfter) ||
		rule.MaxLifetimeSeconds < 1 || rule.MaxLifetimeSeconds > 120 ||
		notAfter.Sub(issuedAt) > time.Duration(rule.MaxLifetimeSeconds)*time.Second {
		return nil, invalid("credential lifetime outside its historical rule")
	}
	return &VerifiedRequest{
		Request: req, Credential: cred, CredentialRaw: credRaw,
		CredentialDigest: digestBytes(credRaw), Rule: rule, RulePolicy: piece,
		RequestDigest: digestBytes(raw), NotAfter: notAfter,
	}, nil
}

// Head is one evidence journal head in an attestation.
type Head struct {
	Seq    uint64 `json:"seq"`
	Digest string `json:"digest"`
}

// Heads commits to the admission and fence evidence journals.
type Heads struct {
	Admission Head `json:"admission"`
	Fence     Head `json:"fence"`
}

// Attestation is R's node-signed admission evidence assertion.
type Attestation struct {
	V                  int      `json:"v"`
	Type               string   `json:"type"`
	Domain             string   `json:"domain"`
	SubjectNode        string   `json:"subject_node"`
	AudienceNode       string   `json:"audience_node"`
	RequestID          string   `json:"request_id"`
	MsgID              string   `json:"msg_id"`
	RuleID             string   `json:"rule_id"`
	ActionDigest       string   `json:"action_digest"`
	RequestDigest      string   `json:"request_digest"`
	CredentialID       string   `json:"credential_id"`
	CredentialIssuer   string   `json:"credential_issuer"`
	CredentialDigest   string   `json:"credential_digest"`
	CredentialNotAfter string   `json:"credential_not_after"`
	Result             string   `json:"result"`
	EvidenceJournal    string   `json:"evidence_journal"`
	EvidenceSeq        uint64   `json:"evidence_seq"`
	DifferingFields    []string `json:"differing_fields"`
	Heads              Heads    `json:"heads"`
	PolicySeq          uint64   `json:"policy_seq"`
	PolicyDigest       string   `json:"policy_digest"`
	ReceiptDigest      string   `json:"receipt_digest"`
	AttestedAt         string   `json:"attested_at"`
	UncertaintyMS      uint64   `json:"uncertainty_ms"`
	Sig                string   `json:"sig"`
}

var attestationMembers = []string{"v", "type", "domain", "subject_node", "audience_node",
	"request_id", "msg_id", "rule_id", "action_digest", "request_digest",
	"credential_id", "credential_issuer", "credential_digest", "credential_not_after",
	"result", "evidence_journal", "evidence_seq", "differing_fields", "heads",
	"policy_seq", "policy_digest", "receipt_digest", "attested_at", "uncertainty_ms", "sig"}

func (a *Attestation) unsigned() ([]byte, error) {
	u := *a
	u.Sig = ""
	return jcs.Marshal(&u)
}

func signAttestation(a *Attestation, nodePriv ed25519.PrivateKey) ([]byte, error) {
	body, err := a.unsigned()
	if err != nil {
		return nil, err
	}
	a.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(nodePriv, append([]byte(AttestationDomain+"\n"), body...)))
	out, err := jcs.Marshal(a)
	if err != nil || len(out) > MaxAttestationBytes {
		return nil, invalid("attestation encoding")
	}
	return out, nil
}

func strictAttestationShape(raw []byte) (map[string]any, error) {
	if len(raw) > MaxAttestationBytes {
		return nil, invalid("attestation size")
	}
	v, err := jcs.Decode(raw)
	obj, ok := v.(map[string]any)
	if err != nil || !ok || len(obj) != len(attestationMembers) {
		return nil, invalid("attestation member set")
	}
	for _, name := range attestationMembers {
		if obj[name] == nil {
			return nil, invalid("missing or null member %s", name)
		}
	}
	heads, ok := obj["heads"].(map[string]any)
	if !ok || len(heads) != 2 || heads["admission"] == nil || heads["fence"] == nil {
		return nil, invalid("attestation heads")
	}
	for _, name := range []string{"admission", "fence"} {
		head, ok := heads[name].(map[string]any)
		if !ok || len(head) != 2 || head["seq"] == nil || head["digest"] == nil {
			return nil, invalid("attestation head %s", name)
		}
	}
	return obj, nil
}

// ParseAttestation strictly decodes the document structure without checking
// the signature or result semantics.
func ParseAttestation(raw []byte) (*Attestation, error) {
	if _, err := strictAttestationShape(raw); err != nil {
		return nil, err
	}
	var a Attestation
	if err := jcs.Unmarshal(raw, &a); err != nil {
		return nil, invalid("attestation JSON is invalid")
	}
	return &a, nil
}

// Receiver verifies an S request and drives admission store attestation.
type Receiver struct {
	LocalNode     string
	NodeKey       ed25519.PrivateKey
	Roster        *roster.Roster
	CurrentPolicy *delegationpolicy.Policy
	PolicyAt      func(int64) (*delegationpolicy.Policy, error)
	Clock         func() (delegationclock.TrustedTime, error)
	Reason        string
}

// Attest verifies rawRequest and resolves or creates the fence under the
// admission store lock, signing only after the evidence state is durable.
func (rc Receiver) Attest(store *delegationadmission.Store, rawRequest []byte) ([]byte, error) {
	if store == nil || len(rc.NodeKey) != ed25519.PrivateKeySize || !reasonRE.MatchString(rc.Reason) {
		return nil, invalid("receiver attestation context")
	}
	vr, err := VerifyRequestForReceiver(rawRequest, rc.LocalNode, rc.Roster, rc.CurrentPolicy, rc.PolicyAt)
	if err != nil {
		return nil, err
	}
	curDigest, err := rc.CurrentPolicy.Digest()
	if err != nil {
		return nil, invalid("current policy digest")
	}
	in := delegationadmission.AttestInput{
		Domain: vr.Credential.Domain, SubjectNode: vr.Credential.SubjectNode,
		ReceiverNode: rc.LocalNode, RequestID: vr.Credential.RequestID,
		MsgID: vr.Request.MsgID, RuleID: vr.Credential.RuleID,
		ActionDigest: vr.Credential.ActionDigest, CredentialID: vr.Credential.ID,
		CredentialIssuer: vr.Credential.Issuer, CredentialDigest: vr.CredentialDigest,
		CredentialNotAfter:       vr.Credential.NotAfter,
		AttestationRequestDigest: vr.RequestDigest, Reason: rc.Reason,
	}
	var out []byte
	err = store.Attest(in, rc.Clock, func(o delegationadmission.AttestOutcome) error {
		diff := append([]string(nil), o.DifferingFields...)
		if diff == nil {
			diff = []string{}
		}
		receiptDigest := ""
		if o.Result == "admitted" && o.Record != nil {
			receiptDigest = ReceiptDigest(o.Record.Receipt)
		}
		a := &Attestation{
			V: Version, Type: AttestationType, Domain: vr.Credential.Domain,
			SubjectNode: vr.Credential.SubjectNode, AudienceNode: rc.LocalNode,
			RequestID: vr.Credential.RequestID, MsgID: vr.Request.MsgID,
			RuleID: vr.Credential.RuleID, ActionDigest: vr.Credential.ActionDigest,
			RequestDigest: vr.RequestDigest, CredentialID: vr.Credential.ID,
			CredentialIssuer: vr.Credential.Issuer, CredentialDigest: vr.CredentialDigest,
			CredentialNotAfter: vr.Credential.NotAfter,
			Result:             o.Result, EvidenceJournal: o.EvidenceJournal, EvidenceSeq: o.EvidenceSeq,
			DifferingFields: diff,
			Heads: Heads{
				Admission: Head{Seq: o.Heads.Admission.Seq, Digest: o.Heads.Admission.Digest},
				Fence:     Head{Seq: o.Heads.Fence.Seq, Digest: o.Heads.Fence.Digest},
			},
			PolicySeq: uint64(rc.CurrentPolicy.Seq), PolicyDigest: curDigest,
			ReceiptDigest: receiptDigest,
			AttestedAt:    ids.Format(o.Trusted.Now.UTC()),
			UncertaintyMS: uint64(o.Trusted.Uncertainty / time.Millisecond),
		}
		raw, err := signAttestation(a, rc.NodeKey)
		if err != nil {
			return err
		}
		out = raw
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, invalid("attestation was not signed")
	}
	return out, nil
}

// Expected is S's local expectation for one attestation resolution.
type Expected struct {
	Domain              string
	SubjectNode         string
	AudienceNode        string
	RequestID           string
	MsgID               string
	RuleID              string
	ActionDigest        string
	RequestDigest       string
	CredentialID        string
	CredentialIssuer    string
	CredentialDigest    string
	CredentialNotAfter  string
	CredentialPolicySeq uint64
	// PolicyDigestAt reports S's held policy digest at seq, if held.
	PolicyDigestAt func(seq uint64) (string, bool)
	ReceiptDigests []string
	Now            time.Time
}

var allowedDiffering = map[string]bool{
	"request_id": true, "msg_id": true, "rule_id": true, "action_digest": true,
	"credential_id": true, "credential_issuer": true, "credential_digest": true,
	"credential_not_after": true, "subject_node": true, "receiver_node": true,
}

func validHeads(h Heads) error {
	for _, head := range []Head{h.Admission, h.Fence} {
		if head.Seq >= 1<<53 {
			return invalid("head sequence outside range")
		}
		if head.Seq == 0 {
			if head.Digest != EmptyJournalDigest {
				return invalid("seq 0 requires the empty journal digest")
			}
		} else if head.Digest == EmptyJournalDigest || !digestRE.MatchString(head.Digest) {
			return invalid("seq above 0 requires a nonempty journal digest")
		}
	}
	return nil
}

func validateAttestationFields(a *Attestation, exp Expected) error {
	if a.V != Version || a.Type != AttestationType {
		return invalid("attestation header")
	}
	if !validText(a.Domain, 128) || !identity.ValidNodeID(a.SubjectNode) || !identity.ValidNodeID(a.AudienceNode) {
		return invalid("attestation identity")
	}
	if !validUUIDv7(a.RequestID) || !validUUIDv7(a.MsgID) || a.RequestID == a.MsgID {
		return invalid("attestation request identifiers")
	}
	if !validRuleID(a.RuleID) || !digestRE.MatchString(a.ActionDigest) || !digestRE.MatchString(a.RequestDigest) {
		return invalid("attestation request binding")
	}
	if !validUUIDv7(a.CredentialID) || !validText(a.CredentialIssuer, 128) ||
		!digestRE.MatchString(a.CredentialDigest) {
		return invalid("attestation credential")
	}
	if _, err := canonicalTime(a.CredentialNotAfter); err != nil {
		return invalid("attestation credential_not_after")
	}
	if _, err := canonicalTime(a.AttestedAt); err != nil {
		return invalid("attestation attested_at")
	}
	if err := validHeads(a.Heads); err != nil {
		return err
	}
	if a.PolicySeq >= 1<<53 || !digestRE.MatchString(a.PolicyDigest) {
		return invalid("attestation policy head")
	}
	if a.UncertaintyMS > uint64(delegationclock.MaxUncertainty/time.Millisecond) {
		return invalid("attestation uncertainty")
	}
	switch a.Result {
	case "admitted":
		if a.EvidenceJournal != "admission" || a.EvidenceSeq == 0 || a.EvidenceSeq > a.Heads.Admission.Seq {
			return invalid("admitted evidence sequence")
		}
		if len(a.DifferingFields) != 0 || !digestRE.MatchString(a.ReceiptDigest) {
			return invalid("admitted evidence fields")
		}
	case "not_admitted":
		if a.EvidenceJournal != "fence" || a.EvidenceSeq == 0 || a.EvidenceSeq > a.Heads.Fence.Seq {
			return invalid("not_admitted evidence sequence")
		}
		if len(a.DifferingFields) != 0 || a.ReceiptDigest != "" {
			return invalid("not_admitted evidence fields")
		}
	case "inconsistent":
		var head uint64
		switch a.EvidenceJournal {
		case "admission":
			head = a.Heads.Admission.Seq
		case "fence":
			head = a.Heads.Fence.Seq
		default:
			return invalid("inconsistent evidence journal")
		}
		if a.EvidenceSeq == 0 || a.EvidenceSeq > head {
			return invalid("inconsistent evidence sequence")
		}
		if len(a.DifferingFields) == 0 || a.ReceiptDigest != "" {
			return invalid("inconsistent evidence fields")
		}
		seen := map[string]bool{}
		for i, f := range a.DifferingFields {
			if !allowedDiffering[f] || seen[f] || (i > 0 && a.DifferingFields[i-1] >= f) {
				return invalid("inconsistent differing_fields")
			}
			seen[f] = true
		}
	default:
		return invalid("attestation result")
	}
	return nil
}

func matchExpected(a *Attestation, exp Expected) error {
	switch {
	case a.Domain != exp.Domain || a.SubjectNode != exp.SubjectNode || a.AudienceNode != exp.AudienceNode:
		return invalid("attestation request fields mismatch")
	case a.RequestID != exp.RequestID || a.MsgID != exp.MsgID || a.RuleID != exp.RuleID:
		return invalid("attestation request identity mismatch")
	case a.ActionDigest != exp.ActionDigest || a.RequestDigest != exp.RequestDigest:
		return invalid("attestation action or request digest mismatch")
	case a.CredentialID != exp.CredentialID || a.CredentialIssuer != exp.CredentialIssuer ||
		a.CredentialDigest != exp.CredentialDigest || a.CredentialNotAfter != exp.CredentialNotAfter:
		return invalid("attestation credential mismatch")
	}
	if exp.CredentialPolicySeq == 0 || exp.CredentialPolicySeq >= 1<<53 ||
		a.PolicySeq < exp.CredentialPolicySeq {
		return invalid("attestation policy sequence is behind the credential")
	}
	if exp.PolicyDigestAt != nil {
		if d, held := exp.PolicyDigestAt(a.PolicySeq); held && d != a.PolicyDigest {
			return invalid("attestation policy digest does not match S's held policy")
		}
	}
	if exp.Now.IsZero() {
		return invalid("S now is required")
	}
	notAfter, err := canonicalTime(a.CredentialNotAfter)
	if err != nil {
		return err
	}
	attested, err := canonicalTime(a.AttestedAt)
	if err != nil {
		return err
	}
	u := time.Duration(a.UncertaintyMS) * time.Millisecond
	if !attested.Add(-u).After(notAfter) {
		return invalid("attestation is not timely after credential expiry")
	}
	if attested.After(exp.Now.UTC().Add(u)) {
		return invalid("attestation time is in the future")
	}
	if a.Result == "admitted" && len(exp.ReceiptDigests) > 0 {
		found := false
		for _, d := range exp.ReceiptDigests {
			if d == a.ReceiptDigest {
				found = true
				break
			}
		}
		if !found {
			return invalid("attestation receipt digest does not match a held receipt")
		}
	}
	return nil
}

// VerifyAttestation is the pure S-side verifier: it authenticates R's node
// signature for audience_node via the roster, checks the strict schema,
// result-specific evidence rules, policy history assertion and timing.
func VerifyAttestation(raw []byte, r *roster.Roster, exp Expected) (*Attestation, error) {
	if r == nil {
		return nil, invalid("roster is required")
	}
	if _, err := strictAttestationShape(raw); err != nil {
		return nil, err
	}
	a, err := ParseAttestation(raw)
	if err != nil {
		return nil, err
	}
	if err := validateAttestationFields(a, exp); err != nil {
		return nil, err
	}
	node, ok := r.Lookup(a.AudienceNode)
	if !ok {
		return nil, invalid("attestation audience node is not in the roster")
	}
	pub, err := identity.ParseSignKey(node.SignKey)
	if err != nil {
		return nil, invalid("roster audience sign key")
	}
	body, err := a.unsigned()
	if err != nil {
		return nil, invalid("attestation unsigned body")
	}
	sig, err := decodeSig(a.Sig)
	if err != nil || !ed25519.Verify(pub, append([]byte(AttestationDomain+"\n"), body...), sig) {
		return nil, invalid("attestation receiver signature failed")
	}
	if err := matchExpected(a, exp); err != nil {
		return nil, err
	}
	return a, nil
}
