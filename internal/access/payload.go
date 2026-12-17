// Package access is the payload half of slice 2 (SPEC 7, appendix B.8): the
// shape of the eight access.* messages and the checks that can be made on a
// payload without knowing anything about the node's policy.
//
// It is deliberately not the decision logic. Whether a request may be granted is
// the holder's policy (SPEC 7, policy file); whether a grant was already redeemed
// is the ledger's (internal/delegation). This package only answers "is this a
// well-formed access message", so that a malformed one is refused at the door
// instead of reaching a policy that would have to re-check the same fields.
//
// What it enforces and why each one matters:
//
//   - request_id is a UUIDv7. Dedup and the ledger both key on it, and a
//     hand-made id ("req-1") can collide across peers, silently collapsing two
//     requests into one.
//   - scope_hash is recomputed from scope and compared. A decision binds the
//     exact scope it was made against; without the recomputation a caller could
//     keep the hash and widen the scope, and every later check would agree with
//     the hash.
//   - purpose comes from a closed vocabulary plus custom:<slug> (SPEC 7). An
//     unrecognised value is refused rather than treated as read, because "read"
//     is the least scrutinised label in any policy file.
//   - a redirect carries the original request verbatim and its original
//     signature. A redirector that could re-sign would be able to speak as the
//     requester, which is precisely the authority it does not have.
package access

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/mmini-bot/a2a/internal/jcs"
)

// Purposes is the closed vocabulary of SPEC 7. custom:<slug> is accepted in
// addition to these, and nothing else is.
var Purposes = []string{"read", "export", "share", "backup", "audit", "debug"}

var (
	customPurpose = regexp.MustCompile(`^custom:[a-z0-9]+(-[a-z0-9]+)*$`)
	uuidv7        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// ValidPurpose reports whether p is in the vocabulary or a well-formed custom slug.
func ValidPurpose(p string) bool {
	for _, s := range Purposes {
		if s == p {
			return true
		}
	}
	return customPurpose.MatchString(p)
}

// ValidRequestID reports whether id is a UUIDv7. Lowercase, RFC 4122 layout, version
// nibble 7, variant 10xx.
func ValidRequestID(id string) bool { return uuidv7.MatchString(id) }

// Scope is the part of a dataset a request asks for (SPEC 7).
type Scope struct {
	Fields []string    `json:"fields,omitempty"`
	Rows   []RowRange  `json:"rows,omitempty"`
	Window *TimeWindow `json:"window,omitempty"`
}

// RowRange is a half-open row range, [From, To).
type RowRange struct {
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

// TimeWindow bounds a request in time.
type TimeWindow struct {
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
}

// ScopeHash returns sha256:<hex> over the JCS encoding of s. JCS is used because
// two implementations must agree on the bytes: map iteration order and key
// ordering would otherwise make the same scope hash differently in Go and in any
// other language.
func ScopeHash(s Scope) (string, error) {
	raw, err := jcs.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("encoding scope: %w", err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Request is access.request (B.8).
type Request struct {
	RequestID string `json:"request_id"`
	Dataset   string `json:"dataset"`
	Purpose   string `json:"purpose"`
	Scope     Scope  `json:"scope"`
	ScopeHash string `json:"scope_hash"`
	WantedBy  string `json:"wanted_by,omitempty"`
	Note      string `json:"note,omitempty"`
}

// Redirect is access.redirect (B.8).
//
// RequestEnvelope is the original envelope byte for byte, and it is what makes the
// redirect verifiable: a signature covers the whole envelope, so the Keeper can only
// check one against the envelope it was made over. Carrying the signature alone - the
// shape this started as - cannot be verified by anyone, because there is nothing to
// verify it over. Request is the same document already parsed, for the convenience of
// an implementation that wants to read it before verifying; it is not what is checked.
type Redirect struct {
	RequestID      string  `json:"request_id"`
	RedirectedBy   string  `json:"redirected_by"`
	RedirectReason string  `json:"redirect_reason"`
	Request        Request `json:"request"`
	// RequestEnvelope is base64 in JSON ([]byte marshals that way), which keeps a
	// signed document intact through a round trip that re-encodes everything else.
	RequestEnvelope []byte `json:"request_envelope"`
	RequestFrom     string `json:"request_from"`
	RequestAgent    string `json:"request_agent,omitempty"`
}

// Decision is access.decision (B.8).
type Decision struct {
	RequestID string `json:"request_id"`
	Decision  string `json:"decision"` // grant | refuse | escalate
	DecidedBy string `json:"decided_by"`
	Dataset   string `json:"dataset"`
	ScopeHash string `json:"scope_hash"`
	Reason    string `json:"reason,omitempty"`
	Grant     *Grant `json:"grant,omitempty"`
}

// Grant is the authorisation a decision carries (B.8). It is not
// delegation.Grant: that one records a re-delegation that actually happened and is
// signed by the Keeper. This one is the holder's answer to a request, and its
// validity window is what the holder will honour.
type Grant struct {
	GrantID   string    `json:"grant_id"`
	Holder    string    `json:"holder"`
	Requester Principal `json:"requester"`
	NotBefore string    `json:"not_before"`
	NotAfter  string    `json:"not_after"`
}

// Principal is a node, optionally narrowed to one agent on it.
type Principal struct {
	Node  string `json:"node"`
	Agent string `json:"agent,omitempty"`
}

// Escalation is access.escalation (B.8).
type Escalation struct {
	RequestID      string  `json:"request_id"`
	EscalatedBy    string  `json:"escalated_by"`
	Recommendation string  `json:"recommendation"` // grant | refuse
	Reason         string  `json:"reason,omitempty"`
	Request        Request `json:"request"`
}

// Approval is access.approval (B.8). It is the only kind whose signature is checked
// against the approver key rather than a roster node key, which is why the payload
// names the host that escalated.
type Approval struct {
	ApprovalID    string    `json:"approval_id"`
	RequestID     string    `json:"request_id"`
	Requester     Principal `json:"requester"`
	Dataset       string    `json:"dataset"`
	ScopeHash     string    `json:"scope_hash"`
	Holder        string    `json:"holder"`
	DecidedByHost string    `json:"decided_by_host"`
	Decision      string    `json:"decision"` // grant | refuse
	NotBefore     string    `json:"not_before,omitempty"`
	NotAfter      string    `json:"not_after,omitempty"`
	Reason        string    `json:"reason,omitempty"`
}

// Redeem is access.redeem (B.8).
type Redeem struct {
	RequestID  string    `json:"request_id"`
	GrantID    string    `json:"grant_id"`
	RedeemedBy Principal `json:"redeemed_by"`
}

// Result is access.result (B.8).
type Result struct {
	RequestID string `json:"request_id"`
	Outcome   string `json:"outcome"` // granted | refused | expired
	Grant     *Grant `json:"grant,omitempty"`
	// Export is the signed capability for a slice-2 vault pickup. It carries no
	// data; Delivered stays false until the vault actually streams the bytes.
	Export    *ExportTicket `json:"export,omitempty"`
	Delivered bool          `json:"delivered"`
	// Detail explains a result the requester would otherwise have to guess at. It is
	// receiver-facing wording about this exchange, not diagnostics: the internal reason
	// a check failed stays in the holder's audit log.
	Detail string `json:"detail,omitempty"`
}

// Status is access.status (B.8): a progress notification, never a failure report
// for a redirect.
type Status struct {
	RequestID string `json:"request_id"`
	State     string `json:"state"`
	At        string `json:"at"`
	Detail    string `json:"detail,omitempty"`
}

// Kinds are the eight access.* envelope kind strings (B.8). They live here as
// strings rather than as envelope.Kind so this package does not depend on the
// envelope package - the node knows both, and this package knows only what a
// payload must look like.
const (
	KindRequest    = "access.request"
	KindRedirect   = "access.redirect"
	KindDecision   = "access.decision"
	KindEscalation = "access.escalation"
	KindApproval   = "access.approval"
	KindRedeem     = "access.redeem"
	KindResult     = "access.result"
	KindStatus     = "access.status"
)

// ErrNotAccessKind is returned for a kind this package does not handle.
var ErrNotAccessKind = errors.New("access: not an access kind")

// ErrBadJSON is returned when a payload is not JSON, or carries a member this
// package does not know.
//
// Unknown members are refused rather than ignored. A payload that carries a field
// the receiver does not read is a field the sender and receiver disagree about, and
// a signed document whose meaning depends on which side is reading it is exactly
// what the signature was supposed to prevent. Adding a field is a protocol change,
// not an additive convenience.
var ErrBadJSON = errors.New("access: payload is not a well-formed access document")

// Validate decodes plain as the payload for kind and runs that payload's checks.
// It is the one entry point the receive path needs.
func Validate(kind string, plain []byte) error {
	decode := func(v any) error {
		dec := json.NewDecoder(bytes.NewReader(plain))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			return fmt.Errorf("%w: %v", ErrBadJSON, err)
		}
		// One JSON document, nothing after it.
		if dec.More() {
			return fmt.Errorf("%w: trailing data after the document", ErrBadJSON)
		}
		return nil
	}
	switch kind {
	case KindRequest:
		var v Request
		if err := decode(&v); err != nil {
			return err
		}
		return v.ValidateRequest()
	case KindRedirect:
		var v Redirect
		if err := decode(&v); err != nil {
			return err
		}
		return v.Validate()
	case KindDecision:
		var v Decision
		if err := decode(&v); err != nil {
			return err
		}
		return v.Validate()
	case KindEscalation:
		var v Escalation
		if err := decode(&v); err != nil {
			return err
		}
		return v.Validate()
	case KindApproval:
		// ApprovalSigned, not Approval: the document on the wire carries the approver's
		// signature, and the strict decoder refuses unknown fields - which is how the
		// unsigned shape was caught refusing every real approval as a bad payload.
		var v ApprovalSigned
		if err := decode(&v); err != nil {
			return err
		}
		return v.Validate()
	case KindRedeem:
		var v Redeem
		if err := decode(&v); err != nil {
			return err
		}
		return v.Validate()
	case KindResult:
		var v Result
		if err := decode(&v); err != nil {
			return err
		}
		return v.Validate()
	case KindStatus:
		var v Status
		if err := decode(&v); err != nil {
			return err
		}
		return v.Validate()
	default:
		return fmt.Errorf("%w: %q", ErrNotAccessKind, kind)
	}
}

// Validation errors. They are values so a caller can map them onto the node's
// receipt reasons rather than string-matching a message.
var (
	ErrBadRequestID = errors.New("access: request_id is not a UUIDv7")
	ErrNoDataset    = errors.New("access: dataset is empty")
	ErrBadPurpose   = errors.New("access: purpose is not in the vocabulary")
	ErrScopeHash    = errors.New("access: scope_hash does not match scope")
	ErrBadDecision  = errors.New("access: decision is not grant, refuse or escalate")
	ErrNoGrant      = errors.New("access: decision grants but carries no grant")
	ErrStrayGrant   = errors.New("access: decision is not a grant but carries one")
	ErrBadGrant     = errors.New("access: grant is incomplete")
	ErrNoSignature  = errors.New("access: redirect carries no original envelope to verify")
	ErrNotRequest   = errors.New("access: payload does not name a request")
)

// ValidateRequest checks a request, including recomputing its scope hash.
func (r Request) ValidateRequest() error {
	if !ValidRequestID(r.RequestID) {
		return ErrBadRequestID
	}
	if r.Dataset == "" {
		return ErrNoDataset
	}
	if !ValidPurpose(r.Purpose) {
		return ErrBadPurpose
	}
	sum, err := ScopeHash(r.Scope)
	if err != nil {
		return err
	}
	if r.ScopeHash != sum {
		return fmt.Errorf("%w: got %s want %s", ErrScopeHash, r.ScopeHash, sum)
	}
	return nil
}

// Validate checks a redirect. The original request is validated too: a redirector
// forwarding a malformed request is forwarding something the Keeper will refuse,
// and failing here names the redirect rather than the request as the bad message.
func (r Redirect) Validate() error {
	if !ValidRequestID(r.RequestID) {
		return ErrBadRequestID
	}
	if r.RedirectedBy == "" || r.RequestFrom == "" {
		return ErrNotRequest
	}
	if len(r.RequestEnvelope) == 0 {
		return ErrNoSignature
	}
	if r.Request.RequestID != r.RequestID {
		return fmt.Errorf("%w: request_id %q does not match the carried request %q",
			ErrNotRequest, r.RequestID, r.Request.RequestID)
	}
	return r.Request.ValidateRequest()
}

// Validate checks a decision, including the grant/decision agreement: a grant that
// says grant without a grant, or a refusal that carries one, is the shape of a bug
// in the sender and is refused here rather than at the ledger.
func (d Decision) Validate() error {
	if !ValidRequestID(d.RequestID) {
		return ErrBadRequestID
	}
	if d.DecidedBy == "" || d.Dataset == "" {
		return ErrNoDataset
	}
	switch d.Decision {
	case "grant":
		if d.Grant == nil {
			return ErrNoGrant
		}
		return d.Grant.validate()
	case "refuse", "escalate":
		if d.Grant != nil {
			return ErrStrayGrant
		}
		return nil
	default:
		return ErrBadDecision
	}
}

func (g Grant) validate() error {
	if !ValidRequestID(g.GrantID) {
		return fmt.Errorf("%w: grant_id", ErrBadGrant)
	}
	if g.Holder == "" || g.Requester.Node == "" {
		return fmt.Errorf("%w: holder or requester", ErrBadGrant)
	}
	if g.NotBefore == "" || g.NotAfter == "" {
		return fmt.Errorf("%w: validity window", ErrBadGrant)
	}
	return nil
}

// Validate checks an escalation.
func (e Escalation) Validate() error {
	if !ValidRequestID(e.RequestID) {
		return ErrBadRequestID
	}
	if e.EscalatedBy == "" {
		return ErrNoDataset
	}
	if e.Recommendation != "grant" && e.Recommendation != "refuse" {
		return ErrBadDecision
	}
	if e.Request.RequestID != e.RequestID {
		return fmt.Errorf("%w: request_id %q does not match the carried request %q",
			ErrNotRequest, e.RequestID, e.Request.RequestID)
	}
	return e.Request.ValidateRequest()
}

// Validate checks an approval.
func (a Approval) Validate() error {
	if !ValidRequestID(a.ApprovalID) || !ValidRequestID(a.RequestID) {
		return ErrBadRequestID
	}
	if a.Requester.Node == "" || a.Dataset == "" || a.Holder == "" || a.DecidedByHost == "" {
		return ErrNoDataset
	}
	switch a.Decision {
	case "grant":
		if a.NotBefore == "" || a.NotAfter == "" {
			return fmt.Errorf("%w: approval grants without a window", ErrBadGrant)
		}
	case "refuse":
	default:
		return ErrBadDecision
	}
	return nil
}

// Validate checks a redeem.
func (r Redeem) Validate() error {
	if !ValidRequestID(r.RequestID) || !ValidRequestID(r.GrantID) {
		return ErrBadRequestID
	}
	if r.RedeemedBy.Node == "" {
		return ErrNotRequest
	}
	return nil
}

// Validate checks a result.
func (r Result) Validate() error {
	if !ValidRequestID(r.RequestID) {
		return ErrBadRequestID
	}
	switch r.Outcome {
	case "granted":
		if r.Grant == nil {
			return ErrNoGrant
		}
		if err := r.Grant.validate(); err != nil {
			return err
		}
		if r.Export != nil {
			if err := r.Export.Validate(); err != nil {
				return err
			}
			if r.Export.RequestID != r.RequestID {
				return fmt.Errorf("%w: export request_id does not match the result", ErrBadExport)
			}
			if r.Export.GrantID != r.Grant.GrantID {
				return fmt.Errorf("%w: export grant_id does not match the grant", ErrBadExport)
			}
			if r.Delivered {
				return fmt.Errorf("%w: an export ticket result must not claim delivered", ErrBadExport)
			}
		}
		return nil
	case "refused", "expired":
		if r.Export != nil {
			return fmt.Errorf("%w: a %s result must not carry an export ticket", ErrBadExport, r.Outcome)
		}
		return nil
	default:
		return ErrBadDecision
	}
}

// Validate checks a status. The state names are SPEC 7's; this package does not
// enforce the state machine (that belongs to whoever drives the exchange) but it
// does refuse an empty one, because a status that says nothing is worse than none.
func (s Status) Validate() error {
	if !ValidRequestID(s.RequestID) {
		return ErrBadRequestID
	}
	if s.State == "" || s.At == "" {
		return fmt.Errorf("%w: status needs state and at", ErrNotRequest)
	}
	return nil
}
