// Package envelope defines the A2A envelope, its kinds and its states (SPEC 5),
// with RFC 8785 signing and payload encryption to the receiver.
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/mmini-bot/a2a/internal/identity"

	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Version is the envelope schema version (field "v").
const Version = 1

// MaxInlinePayload is the inline payload limit (SPEC 5).
const MaxInlinePayload = 256 << 10

// MaxInlineText is the dispatch convention for a message's text (ARCH-383).
// The wire limit is MaxInlinePayload; this is the smaller size above which a
// text body is almost always a mis-delivery, because last-mile consumers such
// as grok's routine delivery path truncate long text silently while the wire
// receipt still says processed. The local API refuses text above it unless the
// sender passes --allow-long-text, and names the attachment channel instead.
const MaxInlineText = 8 << 10

// Kind is the envelope kind.
type Kind string

// Slice-1 kinds.
const (
	KindText      Kind = "msg.text"
	KindTask      Kind = "msg.task"
	KindReply     Kind = "msg.reply"
	KindKnowledge Kind = "knowledge"
	KindFile      Kind = "file"
	KindReceipt   Kind = "receipt"
)

// Slice-2 kinds (SPEC 7, appendix B.8). They were reserved and undeclared until
// slice 2; declaring them here is what makes a build a slice-2 build.
//
// There is no capability negotiation (SPEC 7, version requirement): a slice-1 node
// meeting one of these refuses it as an unknown kind, and names the kind so an
// operator can tell a version skew from a typo. That refusal is the intended
// behaviour of a mixed fleet, not a bug to be smoothed over.
const (
	KindAccessRequest    Kind = "access.request"
	KindAccessRedirect   Kind = "access.redirect"
	KindAccessDecision   Kind = "access.decision"
	KindAccessEscalation Kind = "access.escalation"
	KindAccessApproval   Kind = "access.approval"
	KindAccessRedeem     Kind = "access.redeem"
	KindAccessResult     Kind = "access.result"
	KindAccessStatus     Kind = "access.status"
)

// Slice1Kinds lists every kind a slice-1 node accepts.
var Slice1Kinds = []Kind{KindText, KindTask, KindReply, KindKnowledge, KindFile, KindReceipt}

// Slice2Kinds lists the access.* kinds added in slice 2.
var Slice2Kinds = []Kind{
	KindAccessRequest, KindAccessRedirect, KindAccessDecision, KindAccessEscalation,
	KindAccessApproval, KindAccessRedeem, KindAccessResult, KindAccessStatus,
}

// KindProtected identifies the protected delegation outer envelope.
const KindProtected Kind = "delegation.protected"

// ProtectedKinds are recognised but require separate admission.
var ProtectedKinds = []Kind{KindProtected}

// KnownKinds lists the names this build recognises, including disabled kinds.
var KnownKinds = slices.Concat(Slice1Kinds, Slice2Kinds, ProtectedKinds)

// ValidKind reports whether k is recognised. It does not imply admission.
func ValidKind(k Kind) bool {
	return slices.Contains(KnownKinds, k)
}

// IsProtectedKind reports whether k must be excluded from ordinary handling.
func IsProtectedKind(k Kind) bool {
	return slices.Contains(ProtectedKinds, k)
}

// IsAccessKind reports whether k is one of the access.* kinds. The daemon uses it
// to decide whether an inbound envelope is a payload for an agent to read or a
// control message the node handles itself.
func IsAccessKind(k Kind) bool {
	for _, s := range Slice2Kinds {
		if s == k {
			return true
		}
	}
	return false
}

// BlobRef references a blob by content hash (SPEC 6).
type BlobRef struct {
	Hash        string `json:"hash"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type"`
	Name        string `json:"name,omitempty"`
}

// Payload is the receiver-encrypted payload.
type Payload struct {
	Enc         string `json:"enc"`
	RcptKey     string `json:"rcpt_key"`
	CT          string `json:"ct"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type"`
}

// Envelope is the signed envelope (SPEC 5).
type Envelope struct {
	V              int    `json:"v"`
	MsgID          string `json:"msg_id"`
	From           string `json:"from"`
	FromAgent      string `json:"from_agent,omitempty"`
	To             string `json:"to"`
	ToAgent        string `json:"to_agent,omitempty"`
	Kind           Kind   `json:"kind"`
	CorrelationID  string `json:"correlation_id,omitempty"`
	InReplyTo      string `json:"in_reply_to,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	CreatedAt      string `json:"created_at"`
	Deadline       string `json:"deadline"`
	RosterSeq      uint64 `json:"roster_seq"`
	// Delegation names the re-delegation record whose slice this message
	// carries (SPEC 7). It is the one link between a message and its
	// accounting: without it an auditor can read every record but cannot tell
	// which message moved under which one. Empty when the message carries no
	// delegation (the non-dispatch path).
	Delegation  string    `json:"delegation,omitempty"`
	Payload     *Payload  `json:"payload,omitempty"`
	PayloadHash string    `json:"payload_hash"`
	PayloadRefs []BlobRef `json:"payload_refs,omitempty"`
	KeyID       string    `json:"key_id"`
	Sig         string    `json:"sig"`
}

// Wrapper is the unsigned per-attempt transport wrapper.
type Wrapper struct {
	Attempt  int             `json:"attempt"`
	SentAt   string          `json:"sent_at"`
	Envelope json.RawMessage `json:"envelope"`
}

// SenderState is an outbox state. UNROUTABLE is a send-time error, not a state.
type SenderState string

const (
	Queued            SenderState = "QUEUED"
	WaitingPath       SenderState = "WAITING_PATH"
	InFlight          SenderState = "IN_FLIGHT"
	Accepted          SenderState = "ACCEPTED"
	Processed         SenderState = "PROCESSED"
	Done              SenderState = "DONE"
	FailedOutcome     SenderState = "FAILED_OUTCOME"
	Unprocessed       SenderState = "UNPROCESSED"
	FailedUndelivered SenderState = "FAILED_UNDELIVERED"
	Rejected          SenderState = "REJECTED"
	Expired           SenderState = "EXPIRED"
	// BlobWaiting: accepted, but the referenced blob has not moved for the
	// stall grace; `a2a status` says why and for how long.
	BlobWaiting SenderState = "BLOB_WAITING"
)

// Final reports whether no further transition is expected.
func (s SenderState) Final() bool {
	switch s {
	case Done, FailedOutcome, FailedUndelivered, Rejected, Expired:
		return true
	}
	return false
}

// Undelivered reports whether the receiver has not yet accepted.
func (s SenderState) Undelivered() bool {
	return s == Queued || s == WaitingPath || s == InFlight
}

// ReceiverState is an inbox state.
type ReceiverState string

const (
	RxAccepted  ReceiverState = "ACCEPTED"
	RxAvailable ReceiverState = "AVAILABLE"
	RxTaken     ReceiverState = "TAKEN"
	RxCompleted ReceiverState = "COMPLETED"
	RxExpired   ReceiverState = "EXPIRED"
	// RxBlobWaiting: envelope committed, blob bytes not arriving for the
	// stall grace (never AVAILABLE until verified).
	RxBlobWaiting ReceiverState = "BLOB_WAITING"
)

// Receipt is the plaintext payload of a receipt envelope (SPEC 5).
type Receipt struct {
	For     string `json:"for"`
	Stage   string `json:"stage"` // accepted|processed|outcome|rejected|expired
	Outcome string `json:"outcome,omitempty"`
	Detail  string `json:"detail,omitempty"`
	At      string `json:"at"`
}

// Receipt stages.
const (
	StageAccepted  = "accepted"
	StageProcessed = "processed"
	StageOutcome   = "outcome"
	StageRejected  = "rejected"
	StageExpired   = "expired"
	// StageUndeliverable: the receiver cannot open the payload, because the key
	// it was sealed to (payload.rcpt_key) is neither its current key nor one it
	// still retains. The message is returned to the sender rather than
	// silently dropped (SPEC 5, review finding 20).
	StageUndeliverable = "undeliverable"
)

// CanonicalRaw returns the RFC 8785 bytes that are signed: the document
// without its "sig" member. Working on the received bytes (not a re-marshal)
// keeps verification independent of this implementation's struct tags.
func CanonicalRaw(raw []byte) ([]byte, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, err
	}
	m, ok := x.(map[string]any)
	if !ok {
		return nil, errors.New("envelope is not a JSON object")
	}
	delete(m, "sig")
	return jcs.Encode(m)
}

// Canonical returns the signed bytes of an envelope value.
func Canonical(e *Envelope) ([]byte, error) {
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	return CanonicalRaw(raw)
}

// Sign signs the envelope and returns its signed JSON form.
func Sign(e *Envelope, sk ed25519.PrivateKey) (json.RawMessage, error) {
	e.Sig = ""
	c, err := Canonical(e)
	if err != nil {
		return nil, err
	}
	e.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(sk, c))
	return json.Marshal(e)
}

// Parse decodes a raw envelope without verifying it. It goes through the
// canonicaliser's parser (jcs.Unmarshal), not encoding/json alone: a member
// name in another case, a member the schema does not have, or a name used
// twice is refused, so this decoder and the signature cannot disagree about
// what the document says.
func Parse(raw []byte) (*Envelope, error) {
	var e Envelope
	if err := jcs.Unmarshal(raw, &e); err != nil {
		return nil, err
	}
	if e.MsgID == "" || e.From == "" || e.To == "" {
		return nil, errors.New("envelope missing msg_id, from or to")
	}
	return &e, nil
}

// VerifyRaw checks the signature on raw envelope bytes, and that the message id
// is the UUIDv7 shape the dedupe table assumes. The id is checked here rather
// than in Parse so that reading our own stored records stays tolerant: only what
// arrives over the wire with a valid signature has to satisfy the shape.
func VerifyRaw(raw []byte, pub ed25519.PublicKey) (*Envelope, error) {
	e, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	if IsProtectedKind(e.Kind) {
		return nil, ErrProtectedNotEnabled
	}
	if err := ids.ValidateUUIDv7(e.MsgID); err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil {
		return nil, errors.New("bad signature encoding")
	}
	c, err := CanonicalRaw(raw)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, c, sig) {
		return nil, errors.New("signature does not verify")
	}
	return e, nil
}

// VerifyReceipt checks a receipt envelope: signed by signer, from -> to, kind
// receipt, payload decrypts with encPriv and matches payload_hash.
func VerifyReceipt(raw []byte, signer ed25519.PublicKey, from, to string, encPriv *ecdh.PrivateKey) (*Envelope, *Receipt, error) {
	e, err := VerifyRaw(raw, signer)
	if err != nil {
		return nil, nil, err
	}
	if e.Kind != KindReceipt || e.From != from || e.To != to {
		return nil, nil, fmt.Errorf("receipt header mismatch (kind %s, %s -> %s)", e.Kind, e.From, e.To)
	}
	plain, err := Open(e.Payload, encPriv)
	if err != nil {
		return nil, nil, err
	}
	if PayloadHash(plain) != e.PayloadHash {
		return nil, nil, errors.New("receipt payload_hash mismatch")
	}
	var rc Receipt
	if err := jcs.Unmarshal(plain, &rc); err != nil {
		return nil, nil, err
	}
	if e.CorrelationID != "" && e.CorrelationID != rc.Stage {
		return nil, nil, errors.New("receipt stage mismatch")
	}
	return e, &rc, nil
}

// PayloadHash is "sha256:<hex>" of the plaintext payload.
func PayloadHash(plain []byte) string {
	h := sha256.Sum256(plain)
	return "sha256:" + hex.EncodeToString(h[:])
}

// EncScheme names the payload encryption: ephemeral X25519 to the receiver's
// node key, HKDF-SHA256, AES-256-GCM.
const EncScheme = "x25519-hkdf-sha256-aes256gcm"

// Seal encrypts plain to the receiver's X25519 key.
func Seal(plain []byte, contentType string, rcpt *ecdh.PublicKey, rcptKeyID string) (*Payload, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(rcpt)
	if err != nil {
		return nil, err
	}
	aead, err := payloadAEAD(shared, eph.PublicKey().Bytes(), rcpt.Bytes())
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(append([]byte{}, eph.PublicKey().Bytes()...), nonce...)
	out = aead.Seal(out, nonce, plain, []byte(EncScheme))
	return &Payload{Enc: EncScheme, RcptKey: rcptKeyID, CT: base64.StdEncoding.EncodeToString(out),
		Size: int64(len(plain)), ContentType: contentType}, nil
}

// Open decrypts a payload with this node's X25519 key.
func Open(p *Payload, priv *ecdh.PrivateKey) ([]byte, error) {
	if p == nil {
		return nil, nil
	}
	if p.Enc != EncScheme {
		return nil, fmt.Errorf("unsupported payload encryption %q", p.Enc)
	}
	b, err := base64.StdEncoding.DecodeString(p.CT)
	if err != nil || len(b) < 32+12+16 {
		return nil, errors.New("bad payload ciphertext")
	}
	ephPub, err := ecdh.X25519().NewPublicKey(b[:32])
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(ephPub)
	if err != nil {
		return nil, err
	}
	aead, err := payloadAEAD(shared, b[:32], priv.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, b[32:44], b[44:], []byte(EncScheme))
}

func payloadAEAD(shared, ephPub, rcptPub []byte) (cipher.AEAD, error) {
	key := hkdf(shared, append(append([]byte{}, ephPub...), rcptPub...), []byte("a2a payload v1"), 32)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// hkdf is RFC 5869 HKDF-SHA256 (extract and expand).
func hkdf(secret, salt, info []byte, n int) []byte {
	ext := hmac.New(sha256.New, salt)
	ext.Write(secret)
	prk := ext.Sum(nil)
	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		m := hmac.New(sha256.New, prk)
		m.Write(t)
		m.Write(info)
		m.Write([]byte{i})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:n]
}

// OrdinaryStored strictly parses a stored document before trusting its label.
// Matching protected rows are also withheld until a separate handler exists.
func OrdinaryStored(raw []byte, label Kind) bool {
	return ParseOrdinaryStored(raw, label) != nil
}

var receiptPayloadHash = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var receiptFingerprint = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)

func canonicalTimestamp(s string) bool {
	t, err := ids.Parse(s)
	return err == nil && ids.Format(t) == s
}

// ParseOrdinaryStored returns nil for withheld rows. A receipt must carry
// its encrypted payload, even when read from a cached answer.
func ParseOrdinaryStored(raw []byte, label Kind) *Envelope {
	e, err := Parse(raw)
	if err != nil || e.Kind == "" || e.Kind != label || IsProtectedKind(e.Kind) {
		return nil
	}
	if e.Kind == KindReceipt {
		// Withhold legacy receipts without a binding to the original message.
		switch e.CorrelationID {
		case StageAccepted, StageProcessed, StageOutcome, StageRejected, StageExpired, StageUndeliverable:
		default:
			return nil
		}
		if ids.ValidateUUIDv7(e.InReplyTo) != nil {
			return nil
		}
		p := e.Payload
		if e.V != Version || !receiptPayloadHash.MatchString(e.PayloadHash) ||
			p == nil || p.Enc != EncScheme || !receiptFingerprint.MatchString(p.RcptKey) ||
			p.Size < 0 || p.ContentType == "" || len(p.ContentType) > 255 || e.KeyID == "" ||
			ids.ValidateUUIDv7(e.MsgID) != nil || !identity.ValidNodeID(e.From) || !identity.ValidNodeID(e.To) ||
			!canonicalTimestamp(e.CreatedAt) || !canonicalTimestamp(e.Deadline) {
			return nil
		}
		sig, err := base64.StdEncoding.DecodeString(e.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			return nil
		}
		ct, err := base64.StdEncoding.DecodeString(p.CT)
		// X25519 ephemeral public key, GCM nonce and authentication tag.
		if err != nil || len(ct) < 32+12+16 {
			return nil
		}
	}
	return e
}
