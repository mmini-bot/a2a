// Package l3scan holds the two checks the A2A L3 boundary is enforced with on
// the send path: the constrained reference/outcome document (design v0.1
// section 4.2) and the secret-shape scanner (section 4.5). Neither is a
// classifier. The document check constrains what an L3 message may say; the
// scanner catches known credential shapes inside the strings that remain. The
// residual -- a grammar-valid identifier can still carry a value -- is named in
// the design (section 4.8) and is not papered over here.
//
// The scanner patterns live in patterns.json, one file read by this package and
// by the Python responder scanner (a2a-mem scan), and one fixture corpus
// (testdata/scanner-corpus.json) is run against both so the two cannot drift.
package l3scan

import (
	"errors"
	"regexp"
	"strings"

	"github.com/mmini-bot/a2a/internal/jcs"
)

// The two marker media types. They are exact strings: a media type with
// parameters, different letter case, or any other spelling is a variant and is
// refused rather than normalised (design section 4.3).
const (
	MediaRef     = "application/vnd.a2a.l3-ref+json"
	MediaOutcome = "application/vnd.a2a.l3-outcome+json"
)

// The document schemas, one per media type.
const (
	SchemaRef     = "a2a.l3-ref/1"
	SchemaOutcome = "a2a.l3-outcome/1"
)

// Operations a reference may name.
var Operations = map[string]bool{"read": true, "update": true, "delete": true, "export": true}

// Approval statuses a reference may carry.
var ApprovalStatuses = map[string]bool{"pending": true, "approved": true, "denied": true, "expired": true}

// Outcome codes. There is one enum: the outcome document, the completion text
// and the rejected reason codes all use these lowercase values.
var OutcomeCodes = map[string]bool{
	"done":             true,
	"ref_unavailable":  true,
	"approval_pending": true,
	"approval_denied":  true,
	"out_of_scope":     true,
}

// Fixed reasons a refusal is audited with. They are constants, never built from
// input, so a refusal cannot echo a candidate value into the log (design
// section 4.6).
const (
	ReasonNotADocument       = "not_a_document"
	ReasonBadSchema          = "bad_schema"
	ReasonMissingKey         = "missing_key"
	ReasonUnknownKey         = "unknown_key"
	ReasonBadField           = "bad_field"
	ReasonBadApproval        = "bad_approval"
	ReasonSecretShape        = "secret_shape"
	ReasonPurposeNotAllowed  = "purpose_not_allowed"
	ReasonAttachment         = "attachment"
	ReasonReplyRole          = "reply_role"
	ReasonIdentifier         = "identifier"
	ReasonCompletionNotCode  = "completion_not_outcome"
	ReasonCompletionProse    = "completion_reject_reason"
	ReasonMediaTypeVariant   = "media_type_variant"
	ReasonReceiverUnverified = "receiver_unverified"
)

// Refusal is a document that is not a valid L3 payload, or a field that must
// not be sent. Field names the member that failed and is safe to log: it is a
// constant from this package's schema, never the value that failed.
type Refusal struct {
	Reason string
	Field  string
	// Member is the offending member name when the refusal is an unknown key.
	// It is read by tests and by an operator looking at a struct, and is
	// deliberately absent from Error(): that name is whatever the sender
	// typed, so no string this program prints may carry it.
	Member string
	// Code is the local API error code the caller sees. It is empty for a
	// shape check that is only used internally.
	Code string
}

func (e *Refusal) Error() string {
	if e.Field == "" {
		return "L3 payload refused: " + e.Reason
	}
	return "L3 payload refused: " + e.Reason + " (" + e.Field + ")"
}

// Reasons and field patterns from section 4.2.
var (
	requestIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	purposeRe   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	refRe       = regexp.MustCompile(`^vault://[a-z0-9-]{1,32}/items/[A-Za-z0-9_-]{1,64}$`)
	sha256Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidIdentifier reports whether s matches the identifier grammar shared by
// request_id, approval.id, idem and corr.
func ValidIdentifier(s string) bool { return requestIDRe.MatchString(s) }

// ValidPurpose reports whether s is a syntactically valid purpose code. Whether
// the operator allows it is a separate question (the local purpose allow-list).
func ValidPurpose(s string) bool { return purposeRe.MatchString(s) }

// Reference is the reference document. Every key is required except sha256,
// which may be omitted but must not be empty or invalid when present.
type Reference struct {
	Schema    string    `json:"schema"`
	RequestID string    `json:"request_id"`
	Operation string    `json:"operation"`
	Purpose   string    `json:"purpose"`
	Ref       string    `json:"ref"`
	Sha256    *string   `json:"sha256,omitempty"`
	Approval  *Approval `json:"approval"`
}

// Approval is the approval reference a request carries: an id and a status, no
// prose.
type Approval struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// Outcome is the reply document for an L3 thread. It carries no ref, no digest
// and no prose.
type Outcome struct {
	Schema    string `json:"schema"`
	RequestID string `json:"request_id"`
	Outcome   string `json:"outcome"`
}

// Marker is which marker media type a content type names.
type Marker int

const (
	// MarkerNone is not an L3 marker.
	MarkerNone Marker = iota
	// MarkerRef is the reference document marker.
	MarkerRef
	// MarkerOutcome is the outcome document marker.
	MarkerOutcome
)

// IsMarker reports whether ct is exactly one of the two marker media types.
func IsMarker(ct string) bool {
	return ct == MediaRef || ct == MediaOutcome
}

// StoredIsL3 reports whether a stored content type belongs to the L3 family,
// variants included. A stored row was written by a peer, so a near-miss is not
// evidence of an ordinary message: the class must not be escapable by spelling
// it differently. Exact matching (IsMarker) is kept for what this node accepts
// into the outbox.
func StoredIsL3(ct string) bool {
	m, err := MarkerOf(ct)
	return err != nil || m != MarkerNone
}

// MarkerOf classifies a content type. A marker with parameters, in another
// letter case, with surrounding white space, or any other near-miss of the
// vnd.a2a.l3 family is refused as a variant: the boundary is not widened by a
// spelling the sender chose, and it is not evaded by one either.
func MarkerOf(ct string) (Marker, error) {
	if ct == "" {
		return MarkerNone, nil
	}
	base, _, hasParams := strings.Cut(ct, ";")
	// Detection ignores surrounding white space so that a marker cannot hide
	// behind it; acceptance still demands the exact string below. The parsed
	// media type is what mime.ParseMediaType would read, and its result is
	// never used to normalise the value that is sent.
	trimmed := strings.TrimSpace(base)
	lower := strings.ToLower(trimmed)
	switch lower {
	case MediaRef:
		if base != lower || hasParams {
			return MarkerNone, &Refusal{Reason: ReasonMediaTypeVariant, Field: "content_type"}
		}
		return MarkerRef, nil
	case MediaOutcome:
		if base != lower || hasParams {
			return MarkerNone, &Refusal{Reason: ReasonMediaTypeVariant, Field: "content_type"}
		}
		return MarkerOutcome, nil
	}
	if strings.HasPrefix(lower, "application/vnd.a2a.l3") {
		return MarkerNone, &Refusal{Reason: ReasonMediaTypeVariant, Field: "content_type"}
	}
	return MarkerNone, nil
}

// ValidOutcomeCode reports whether s is one of the five outcome codes.
func ValidOutcomeCode(s string) bool { return OutcomeCodes[s] }

// ValidRejectReason reports whether s is an allowed text for a `rejected`
// completion on an L3 row: empty, or one of the fixed reason codes.
func ValidRejectReason(s string) bool {
	return s == "" || (OutcomeCodes[s] && s != "done")
}

// keySet is the decoded JSON object, used to tell a missing member from a
// present one before the typed decode fills the struct.
type keySet map[string]any

func objectOf(raw []byte) (keySet, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, &Refusal{Reason: ReasonNotADocument}
	}
	m, ok := x.(map[string]any)
	if !ok {
		return nil, &Refusal{Reason: ReasonNotADocument}
	}
	return keySet(m), nil
}

// checkKeys enforces "exactly these keys": every required key present, no
// unknown key, and no optional key present with a value the schema does not
// allow.
func (m keySet) checkKeys(required []string, optional []string) error {
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return &Refusal{Reason: ReasonMissingKey, Field: k}
		}
	}
	allowed := map[string]bool{}
	for _, k := range required {
		allowed[k] = true
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for k := range m {
		if !allowed[k] {
			// The member name is not Field: Field names a member of the
			// schema, and that is a constant. This one is the sender's text.
			return &Refusal{Reason: ReasonUnknownKey, Member: k}
		}
	}
	return nil
}

// str returns the member as a string, or a bad_field refusal. A missing member
// is reported as missing by checkKeys first; here a present non-string is bad.
func (m keySet) str(k string) (string, error) {
	v, ok := m[k]
	if !ok {
		return "", &Refusal{Reason: ReasonMissingKey, Field: k}
	}
	s, ok := v.(string)
	if !ok {
		return "", &Refusal{Reason: ReasonBadField, Field: k}
	}
	return s, nil
}

// ValidateReference checks one reference body and returns the typed document
// plus its RFC 8785 canonical bytes (what is stored and sent). Any missing,
// unknown or invalid member is refused; nothing is defaulted, trimmed or
// ignored. purposes is the operator's purpose allow-list; an empty list allows
// nothing.
func ValidateReference(raw []byte, purposes map[string]bool) (*Reference, []byte, error) {
	m, err := objectOf(raw)
	if err != nil {
		return nil, nil, err
	}
	if err := m.checkKeys(
		[]string{"schema", "request_id", "operation", "purpose", "ref", "approval"},
		[]string{"sha256"},
	); err != nil {
		return nil, nil, err
	}
	// The approval object is checked before the typed decode so an unknown
	// member inside it is reported as what it is (unknown_key), not as a
	// generic decode failure.
	am, ok := m["approval"].(map[string]any)
	if !ok {
		return nil, nil, &Refusal{Reason: ReasonBadApproval, Field: "approval"}
	}
	if err := keySet(am).checkKeys([]string{"id", "status"}, nil); err != nil {
		var rf *Refusal
		if errors.As(err, &rf) {
			if rf.Reason == ReasonUnknownKey {
				rf.Member = "approval." + rf.Member
			} else if rf.Field != "" {
				rf.Field = "approval." + rf.Field
			}
		}
		return nil, nil, err
	}
	var r Reference
	if err := jcs.Unmarshal(raw, &r); err != nil {
		return nil, nil, &Refusal{Reason: ReasonBadField}
	}
	if r.Schema != SchemaRef {
		return nil, nil, &Refusal{Reason: ReasonBadSchema, Field: "schema"}
	}
	if !ValidIdentifier(r.RequestID) {
		return nil, nil, &Refusal{Reason: ReasonBadField, Field: "request_id"}
	}
	if !Operations[r.Operation] {
		return nil, nil, &Refusal{Reason: ReasonBadField, Field: "operation"}
	}
	if !ValidPurpose(r.Purpose) {
		return nil, nil, &Refusal{Reason: ReasonBadField, Field: "purpose"}
	}
	if !purposes[r.Purpose] {
		return nil, nil, &Refusal{Reason: ReasonPurposeNotAllowed, Field: "purpose"}
	}
	if !refRe.MatchString(r.Ref) {
		return nil, nil, &Refusal{Reason: ReasonBadField, Field: "ref"}
	}
	// sha256 is optional; when present it must be a string and a bare 64-char
	// lowercase hex digest. An empty string or null is not "omitted".
	if v, ok := m["sha256"]; ok {
		s, isStr := v.(string)
		if !isStr || !sha256Re.MatchString(s) {
			return nil, nil, &Refusal{Reason: ReasonBadField, Field: "sha256"}
		}
		r.Sha256 = &s
	}
	if r.Approval == nil {
		return nil, nil, &Refusal{Reason: ReasonMissingKey, Field: "approval"}
	}
	if !ValidIdentifier(r.Approval.ID) {
		return nil, nil, &Refusal{Reason: ReasonBadApproval, Field: "approval.id"}
	}
	if !ApprovalStatuses[r.Approval.Status] {
		return nil, nil, &Refusal{Reason: ReasonBadApproval, Field: "approval.status"}
	}
	canon, err := jcs.Marshal(&r)
	if err != nil {
		return nil, nil, &Refusal{Reason: ReasonBadField}
	}
	return &r, canon, nil
}

// ValidateOutcome checks one outcome body and returns the typed document plus
// its canonical bytes. All three keys are required and none is optional.
func ValidateOutcome(raw []byte) (*Outcome, []byte, error) {
	m, err := objectOf(raw)
	if err != nil {
		return nil, nil, err
	}
	if err := m.checkKeys([]string{"schema", "request_id", "outcome"}, nil); err != nil {
		return nil, nil, err
	}
	var o Outcome
	if err := jcs.Unmarshal(raw, &o); err != nil {
		return nil, nil, &Refusal{Reason: ReasonBadField}
	}
	if o.Schema != SchemaOutcome {
		return nil, nil, &Refusal{Reason: ReasonBadSchema, Field: "schema"}
	}
	if !ValidIdentifier(o.RequestID) {
		return nil, nil, &Refusal{Reason: ReasonBadField, Field: "request_id"}
	}
	if !OutcomeCodes[o.Outcome] {
		return nil, nil, &Refusal{Reason: ReasonBadField, Field: "outcome"}
	}
	canon, err := jcs.Marshal(&o)
	if err != nil {
		return nil, nil, &Refusal{Reason: ReasonBadField}
	}
	return &o, canon, nil
}

// CheckReferenceFields runs the secret-shape scanner over every string the
// reference carries. The scanner is the second control, not the first: the
// shape rules have already run.
func CheckReferenceFields(r *Reference) error {
	fields := []struct{ name, value string }{
		{"schema", r.Schema},
		{"request_id", r.RequestID},
		{"operation", r.Operation},
		{"purpose", r.Purpose},
		{"ref", r.Ref},
		{"approval.id", r.Approval.ID},
		{"approval.status", r.Approval.Status},
	}
	if r.Sha256 != nil {
		fields = append(fields, struct{ name, value string }{"sha256", *r.Sha256})
	}
	return scanFields(fields)
}

// CheckOutcomeFields runs the scanner over the outcome document's strings.
func CheckOutcomeFields(o *Outcome) error {
	return scanFields([]struct{ name, value string }{
		{"schema", o.Schema},
		{"request_id", o.RequestID},
		{"outcome", o.Outcome},
	})
}

type namedField = struct{ name, value string }

func scanFields(fields []namedField) error {
	s, err := Default()
	if err != nil {
		// A scanner that cannot load its patterns must not silently allow
		// traffic: the refusal is the safe answer, and the reason says why.
		return &Refusal{Reason: ReasonSecretShape, Field: "scanner_unavailable"}
	}
	for _, f := range fields {
		if name, hit := s.Match(f.value); hit {
			return &Refusal{Reason: ReasonSecretShape, Field: f.name + "/" + name}
		}
	}
	return nil
}

// CheckString runs the scanner over one request-level string (idem, corr).
func CheckString(field, value string) error {
	if value == "" {
		return nil
	}
	s, err := Default()
	if err != nil {
		return &Refusal{Reason: ReasonSecretShape, Field: "scanner_unavailable"}
	}
	if name, hit := s.Match(value); hit {
		return &Refusal{Reason: ReasonSecretShape, Field: field + "/" + name}
	}
	return nil
}
