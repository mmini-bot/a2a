// Package opview builds the operator's read-only views of what a node holds:
// the retained encryption keys, the chain a message's data moved under, and the
// installed roster. It is the answer to the question "what is in this node",
// not a second copy of the node's state.
//
// Both callers build the same structs from the same code - the daemon, which
// owns the files and serves the views over the loopback API, and the CLI, which
// prints them - so a permission wall cannot make the two disagree. The daemon
// owns the files; the operator asks the daemon (operations.md, section 5.4).
package opview

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegation"
	"github.com/mmini-bot/a2a/internal/enckeys"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// ShortKeyLife is the warning line for queued ciphertext: a key this close to
// its retention end is one rotation away from making the queue permanently
// unreadable, and the operator still has time to do something about it.
const ShortKeyLife = 7 * 24 * time.Hour

// KeyView is one row of the key table, in both output forms.
type KeyView struct {
	KeyID     string   `json:"key_id"`
	State     string   `json:"state"`
	RetiredAt string   `json:"retired_at,omitempty"`
	ExpiresAt string   `json:"expires_at,omitempty"`
	DaysLeft  *float64 `json:"days_left,omitempty"`
	Usable    bool     `json:"usable"`
	Problem   string   `json:"problem,omitempty"`
}

// QueuedView is one queued ciphertext row that names a key this node holds.
type QueuedView struct {
	Side      string  `json:"side"` // outbox | inbox
	MsgID     string  `json:"msg_id"`
	Peer      string  `json:"peer"`
	State     string  `json:"state"`
	KeyID     string  `json:"key_id"`
	ExpiresAt string  `json:"expires_at"`
	DaysLeft  float64 `json:"days_left"`
	Short     bool    `json:"short_lived"`
	// Problem is why this row cannot be judged like the others: an envelope
	// that will not parse, a recipient key the envelope does not name, or a
	// key this node does not hold. It is never dropped (batch twenty-two,
	// item 14): ciphertext that needs attention is exactly what this view
	// exists to show.
	Problem string `json:"problem,omitempty"`
}

// KeysReport is the answer to `a2a keys retained`.
type KeysReport struct {
	Current    string       `json:"current"`
	Keys       []KeyView    `json:"keys"`
	Queued     []QueuedView `json:"queued"`
	ShortLived int          `json:"short_lived_ciphertext"`
	// NeedsAttention is how many queued rows cannot be read or are sealed
	// to a key this node does not hold.
	NeedsAttention int `json:"needs_attention"`
}

// envelopeKey returns the recipient key id a stored envelope names. An
// envelope that is absent, unparsable or names no key is an error, not an
// empty id: the caller shows it as unreadable instead of dropping the row.
func envelopeKey(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", errors.New("the row carries no stored envelope")
	}
	var e struct {
		Payload *struct {
			RcptKey string `json:"rcpt_key"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return "", fmt.Errorf("the stored envelope is unreadable: %v", err)
	}
	if e.Payload == nil {
		return "", errors.New("the stored envelope has no payload")
	}
	if e.Payload.RcptKey == "" {
		return "", errors.New("the stored envelope names no recipient key")
	}
	return e.Payload.RcptKey, nil
}

// keyStillQueued reports whether an inbox row still owes an operator a
// decryption: the envelope was accepted and the message has not been finished.
func keyStillQueued(r *store.InRecord) bool {
	if r.Rejected || len(r.Envelope) == 0 || r.Answer.Status != store.AnswerAccepted {
		return false
	}
	switch r.State {
	case envelope.RxAccepted, envelope.RxAvailable, envelope.RxTaken, envelope.RxBlobWaiting:
		return true
	}
	return false
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// Keys builds the retained-key view: every usable key, when each stops being
// usable, and any queued ciphertext that is riding on a key with fewer than
// seven days of life left.
func Keys(dataDir string) (KeysReport, error) {
	keys, err := identity.Load(dataDir)
	if err != nil {
		return KeysReport{}, err
	}
	keyRows, err := enckeys.Inspect(dataDir, keys.Enc)
	if err != nil {
		return KeysReport{}, err
	}
	now := time.Now()
	byID := map[string]enckeys.Retention{}
	rep := KeysReport{Current: enckeys.KeyID(keys.Enc.PublicKey()), Keys: []KeyView{}, Queued: []QueuedView{}}
	for _, k := range keyRows {
		byID[k.KeyID] = k
		v := KeyView{KeyID: k.KeyID, State: string(k.State), Usable: k.Usable, Problem: k.Problem}
		if !k.RetiredAt.IsZero() {
			v.RetiredAt = k.RetiredAt.UTC().Format(time.RFC3339)
			v.ExpiresAt = k.ExpiresAt.UTC().Format(time.RFC3339)
			d := round1(k.ExpiresAt.Sub(now).Hours() / 24)
			v.DaysLeft = &d
		}
		rep.Keys = append(rep.Keys, v)
	}

	st, err := store.ReadOnly(dataDir)
	if err != nil {
		return KeysReport{}, err
	}
	add := func(side, msgID, peer, state string, raw json.RawMessage) {
		keyID, kerr := envelopeKey(raw)
		if kerr != nil {
			rep.Queued = append(rep.Queued, QueuedView{Side: side, MsgID: msgID, Peer: peer, State: state,
				Problem: kerr.Error()})
			rep.NeedsAttention++
			return
		}
		k, ok := byID[keyID]
		if !ok {
			// Sealed to a key this node does not hold: it cannot decrypt the
			// row now and nobody else can either, which is worse than a key
			// close to expiry, not better.
			rep.Queued = append(rep.Queued, QueuedView{Side: side, MsgID: msgID, Peer: peer, State: state,
				KeyID: keyID, Problem: "sealed to key " + keyID + ", which this node does not hold"})
			rep.NeedsAttention++
			return
		}
		if k.State != enckeys.KeyRetained {
			return
		}
		q := QueuedView{Side: side, MsgID: msgID, Peer: peer, State: state, KeyID: keyID,
			ExpiresAt: k.ExpiresAt.UTC().Format(time.RFC3339),
			DaysLeft:  round1(k.ExpiresAt.Sub(now).Hours() / 24)}
		q.Short = k.ExpiresAt.Sub(now) < ShortKeyLife
		if q.Short {
			rep.ShortLived++
		}
		rep.Queued = append(rep.Queued, q)
	}
	for _, o := range st.ListOut(func(r *store.OutRecord) bool { return r.State.Undelivered() }) {
		add("outbox", o.MsgID, o.Peer, string(o.State), o.Envelope)
	}
	for _, in := range st.ListIn(keyStillQueued) {
		add("inbox", in.MsgID, in.From, string(in.State), in.Envelope)
	}
	return rep, nil
}

// chainStepView is one hop of the chain a message's data moved under.
type chainStepView struct {
	Record    string           `json:"record"`
	Delegator string           `json:"delegator"`
	Worker    string           `json:"worker"`
	Persist   bool             `json:"persist"`
	Slice     delegation.Slice `json:"slice"`
}

// ChainView is the answer to `a2a delegation show <message-id>`.
type ChainView struct {
	MsgID     string `json:"msg_id"`
	Side      string `json:"side"`
	Peer      string `json:"peer"`
	Record    string `json:"record"`
	Requester string `json:"requester"`
	Grant     struct {
		ID         string   `json:"id"`
		Keeper     string   `json:"keeper"`
		Purpose    string   `json:"purpose"`
		Dataset    string   `json:"dataset"`
		IssuedAt   string   `json:"issued_at"`
		ExpiresAt  string   `json:"expires_at"`
		Redelegate bool     `json:"redelegate"`
		Allow      []string `json:"allow"`
	} `json:"grant"`
	Steps   []chainStepView `json:"steps"`
	Worker  string          `json:"worker"`
	Persist bool            `json:"persist"`
	// RosterSeq is the roster the chain was verified against: the one the
	// grant was issued under, not necessarily the one installed now.
	RosterSeq uint64 `json:"roster_seq"`
}

// messageDelegation finds the message and the record its envelope names.
func messageDelegation(dataDir, msgID string) (side, peer string, rec string, err error) {
	st, err := store.ReadOnly(dataDir)
	if err != nil {
		return "", "", "", err
	}
	var raw json.RawMessage
	if o, ok := st.GetOut(msgID); ok {
		side, peer, raw = "outbox", o.Peer, o.Envelope
	} else if rows := st.FindInAll(msgID); len(rows) > 0 {
		if len(rows) > 1 {
			return "", "", "", &localapi.Error{Code: localapi.CodeConflict,
				Message: fmt.Sprintf("ambiguous inbox message %s: multiple senders", msgID)}
		}
		side, peer, raw = "inbox", rows[0].From, rows[0].Envelope
	} else {
		return "", "", "", &localapi.Error{Code: localapi.CodeNotFound,
			Message: fmt.Sprintf("no outbox or inbox row for message %s", msgID)}
	}
	var e envelope.Envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		return "", "", "", fmt.Errorf("message %s: its stored envelope is unreadable: %v", msgID, err)
	}
	if e.Delegation == "" {
		return "", "", "", &localapi.Error{Code: localapi.CodeConflict,
			Message: fmt.Sprintf("message %s names no delegation record: its envelope carries no delegation link, "+
				"so there is no chain to show", msgID)}
	}
	return side, peer, e.Delegation, nil
}

// historicalKeyLookup resolves a node id under the roster sequence that applied
// at the time, not from today's roster. A chain is history: a delegator who
// signed hop 2 while roster seq 3 was current left the roster in seq 7, and
// verifying hop 2 against seq 7 would report a signature failure for a
// document that was correct when it was made (batch twenty-two, item 14).
func historicalKeyLookup(dataDir string) (delegation.SeqKeyLookup, error) {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return nil, err
	}
	kr, err := cfg.Keyring()
	if err != nil {
		return nil, err
	}
	rs, err := roster.OpenStoreReadOnly(dataDir, kr)
	if err != nil {
		return nil, err
	}
	cache := map[uint64]*roster.Roster{}
	at := func(seq uint64) *roster.Roster {
		if r, ok := cache[seq]; ok {
			return r
		}
		raw, err := rs.Get(seq)
		if err != nil {
			cache[seq] = nil
			return nil
		}
		var r roster.Roster
		if err := json.Unmarshal(raw, &r); err != nil {
			cache[seq] = nil
			return nil
		}
		cache[seq] = &r
		return &r
	}
	return func(seq uint64, node string) (ed25519.PublicKey, bool) {
		if seq == 0 {
			return nil, false
		}
		r := at(seq)
		if r == nil {
			return nil, false
		}
		n, ok := r.Lookup(node)
		if !ok {
			return nil, false
		}
		pub, err := identity.ParseSignKey(n.SignKey)
		if err != nil {
			return nil, false
		}
		return pub, true
	}, nil
}

// Chain builds the chain view for one message. Every hop is verified before
// anything is returned: a chain with a missing or bad link is named and
// refused, never printed in part. Verification uses the roster the grant was
// issued under, and the view says which one that was.
func Chain(dataDir, msgID string) (ChainView, error) {
	side, peer, recID, err := messageDelegation(dataDir, msgID)
	if err != nil {
		return ChainView{}, err
	}
	lookup, err := historicalKeyLookup(dataDir)
	if err != nil {
		return ChainView{}, err
	}
	led, err := delegation.OpenReadOnly(dataDir)
	if err != nil {
		return ChainView{}, err
	}
	c, err := led.ChainOfVerified(recID, lookup)
	if err != nil {
		return ChainView{}, &localapi.Error{Code: localapi.CodeConflict,
			Message: fmt.Sprintf("the chain is not whole: %v", err)}
	}
	v := ChainView{MsgID: msgID, Side: side, Peer: peer, Record: recID, Requester: c.Requester,
		Worker: c.Worker, Persist: c.WorkerPersist, Steps: []chainStepView{}, RosterSeq: c.Grant.RosterSeq}
	v.Grant.ID, v.Grant.Keeper, v.Grant.Purpose = c.GrantID, c.Grant.Keeper, c.Grant.Purpose
	v.Grant.Dataset = c.Grant.Dataset
	v.Grant.IssuedAt, v.Grant.ExpiresAt = c.Grant.IssuedAt, c.Grant.ExpiresAt
	v.Grant.Redelegate, v.Grant.Allow = c.Grant.Redelegate, c.Grant.Allow
	for _, s := range c.Steps {
		v.Steps = append(v.Steps, chainStepView{Record: s.Record, Delegator: s.Delegator, Worker: s.Worker,
			Persist: s.Persist, Slice: s.Slice})
	}
	return v, nil
}

// RosterDocument is the answer to `a2a roster show`: the installed roster
// document exactly as it is stored, so its bytes - the thing that is signed -
// are what the operator reads, together with the verification result. A
// document shown without saying whether it verified is a view that reports the
// file, not the fact (batch twenty-two, item 15).
type RosterDocument struct {
	Path     string          `json:"path"`
	Document json.RawMessage `json:"document"`
	Verified bool            `json:"verified"`
	Seq      uint64          `json:"seq,omitempty"`
	Epoch    uint64          `json:"epoch,omitempty"`
	Signers  []string        `json:"signers,omitempty"`
	Hash     string          `json:"hash,omitempty"`
	// VerifyError is why the stored bytes are not the installed roster: the
	// pinned keys that would accept them do not.
	VerifyError string `json:"verify_error,omitempty"`
}

// Roster returns the installed roster document, verified against the keys this
// node pins. An absent document is a refusal; a present one that does not
// verify comes back with Verified=false and the reason, never as a silent
// pass.
func Roster(dataDir string) (RosterDocument, error) {
	path := filepath.Join(dataDir, "roster", "current.json")
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return RosterDocument{}, &localapi.Error{Code: localapi.CodeNotFound,
				Message: fmt.Sprintf("no roster is installed (%s is absent): install one (a2a roster install)", path)}
		}
		return RosterDocument{}, err
	}
	doc := RosterDocument{Path: path, Document: json.RawMessage(b)}
	cfg, err := config.Load(dataDir)
	if err != nil {
		doc.VerifyError = "the pinned keys cannot be read: " + err.Error()
		return doc, nil
	}
	kr, err := cfg.Keyring()
	if err != nil {
		doc.VerifyError = "a pinned key does not parse: " + err.Error()
		return doc, nil
	}
	if kr, err = roster.AddRetiredPins(dataDir, kr); err != nil {
		doc.VerifyError = "the keys this node retired cannot be read: " + err.Error()
		return doc, nil
	}
	cur, err := roster.Verify(b, kr)
	if err != nil {
		doc.VerifyError = err.Error()
		return doc, nil
	}
	doc.Verified = true
	doc.Seq, doc.Epoch, doc.Signers = cur.Seq, cur.Epoch, cur.Signers
	doc.Hash, _ = roster.Hash(b)
	return doc, nil
}

// SliceText renders a delegation slice for the one-line table.
func SliceText(s delegation.Slice) string {
	var parts []string
	if len(s.Blobs) > 0 {
		parts = append(parts, "blobs=["+strings.Join(s.Blobs, ",")+"]")
	}
	if len(s.Rows) > 0 {
		var rs []string
		for _, r := range s.Rows {
			if r.Dataset != "" {
				rs = append(rs, fmt.Sprintf("%s:%d..%d", r.Dataset, r.From, r.To))
			} else {
				rs = append(rs, fmt.Sprintf("%d..%d", r.From, r.To))
			}
		}
		parts = append(parts, "rows=["+strings.Join(rs, ",")+"]")
	}
	if s.Clearance != "" {
		parts = append(parts, "clearance="+s.Clearance)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}
