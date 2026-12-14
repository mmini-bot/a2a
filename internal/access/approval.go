package access

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/mmini-bot/a2a/internal/jcs"
)

// ApprovalSigned is an approval with the approver's signature over it, in the shape
// that is stored and sent (SPEC 8).
//
// The signature is by the approver key, not a roster node key - the one kind in this
// protocol that is. That is why an approval is verified against the roster's
// approver_key for the host that issued it, and why a node cannot forge one by
// speaking as itself.
type ApprovalSigned struct {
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
	Sig           string    `json:"sig"`
}

// Validate checks an approval as it arrives. Shape only: whether the signature is
// the right signature is a question for the roster and Verify.
func (a ApprovalSigned) Validate() error {
	if a.Sig == "" {
		return errors.New("access: an approval without a signature is not an approval")
	}
	base := Approval{
		ApprovalID: a.ApprovalID, RequestID: a.RequestID, Requester: a.Requester,
		Dataset: a.Dataset, ScopeHash: a.ScopeHash, Holder: a.Holder,
		DecidedByHost: a.DecidedByHost, Decision: a.Decision,
		NotBefore: a.NotBefore, NotAfter: a.NotAfter, Reason: a.Reason,
	}
	return base.Validate()
}

// SigningBytes returns the canonical bytes an approval signature covers: the document
// with `sig` empty, encoded as RFC 8785. A signature over a document that includes
// its own signature cannot be checked, because the value being checked is the thing
// that would change.
func (a ApprovalSigned) SigningBytes() ([]byte, error) {
	a.Sig = ""
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, err
	}
	return jcs.Encode(x)
}

// ValidWindow reports whether a granting approval has a window that is open now. An
// approval that grants with no window is not a grant: "until further notice" has no
// expiry, and an approval that never expires is one nobody has to revisit.
func (a ApprovalSigned) ValidWindow(now time.Time) error {
	if a.Decision != "grant" {
		return nil
	}
	if a.NotBefore == "" || a.NotAfter == "" {
		return errors.New("a granting approval needs both not_before and not_after")
	}
	nb, err := time.Parse(time.RFC3339Nano, a.NotBefore)
	if err != nil {
		return errors.New("not_before is not a timestamp: " + err.Error())
	}
	na, err := time.Parse(time.RFC3339Nano, a.NotAfter)
	if err != nil {
		return errors.New("not_after is not a timestamp: " + err.Error())
	}
	if !na.After(nb) {
		return errors.New("not_after is not after not_before")
	}
	if now.Before(nb) || !now.Before(na) {
		return errors.New("the approval window is not open now")
	}
	return nil
}

// Sign sets the signature over the approval. The caller keeps the document; only the
// field changes.
func (a *ApprovalSigned) Sign(sk ed25519.PrivateKey) error {
	c, err := a.SigningBytes()
	if err != nil {
		return err
	}
	a.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(sk, c))
	return nil
}

// Verify checks the approval's signature against the approver key it names.
func (a ApprovalSigned) Verify(pk ed25519.PublicKey) bool {
	c, err := a.SigningBytes()
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(a.Sig)
	if err != nil {
		return false
	}
	return ed25519.Verify(pk, c, sig)
}
