// Package roster signs, carries and accepts the A2A roster (SPEC 2).
// The cluster roster on the Captain is the single source of truth; this
// package never authors fleet data of its own.
package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/quota"
	"github.com/mmini-bot/a2a/internal/recoverystate"
)

// ErrFork is the hard stop: two rosters with the same seq and different content.
var ErrFork = errors.New("ROSTER_FORK: same seq, different content")

// The file operations the fork record depends on, held in variables so a test
// can make one fail. A node's behaviour when it cannot write, read or remove
// its fork record is part of the contract (batch eleven, item 3), and no file
// can be made unwritable on demand for the user a test runs as.
var (
	writeFile  = fsutil.WriteFileAtomic
	writeJSON  = fsutil.WriteJSONAtomic
	removeFile = os.Remove
)

// ErrNotDurable means the version is in effect and will be loaded after a
// restart, but the store could not prove that the change reached the disk, so
// a crash now may bring back the previous version. Install returns it with
// true, and InstallSegment with the count it installed: the change happened,
// it is just not proven durable.
var ErrNotDurable = errors.New("roster installed, but not proven durable: a crash now may bring back the previous version")

// Human is one person in the roster, at the top level because a person is not
// a property of a machine (SPEC 2, principals). Home is advisory - the node a
// person usually acts from - and never grants authority: it may be absent, and
// a person acts from any node they can reach. SignKey is the person's own
// Ed25519 public key; absent means the host key of the node they act from is
// accepted while they are unenrolled, which is exactly today's behaviour.
type Human struct {
	ID      string `json:"id"`
	Display string `json:"display,omitempty"`
	Home    string `json:"home,omitempty"`
	SignKey string `json:"sign_key,omitempty"`
}

// Node is one node entry, mapped from the cluster roster.
type Node struct {
	ID       string   `json:"id"`
	Role     string   `json:"role,omitempty"`
	OS       string   `json:"os,omitempty"`
	SignKey  string   `json:"sign_key"`
	EncKey   string   `json:"enc_key"`
	TLSSPKI  string   `json:"tls_spki"`
	Listen   []string `json:"listen"`
	Observer []string `json:"observers,omitempty"`
	// Agents names the agent identities this node hosts. It is the signed
	// authority a node compares its local bearer scopes against at start-up
	// (SPEC 3): a local token scoped to an agent the roster does not give this
	// node is a refused start, not a warning. Absent means the roster names no
	// agents, and then the node may only carry its own operator identity.
	//
	// Since batch nineteen an agent's own traffic may be signed by the agent's
	// own key (AgentKeys, below). The list still governs the local API's bearer
	// scopes, and it also governs the wire: a node may not speak as an agent
	// this list does not give it.
	Agents []string `json:"agents,omitempty"`
	// AgentKeys pins the signing key each of those agents uses for its own
	// traffic, by agent name (batch nineteen, part B: one key per agent per
	// host). An agent named in Agents with no entry here is still on the host
	// key, which is the migration path: peers keep accepting the host key for
	// agents whose keys have not been enrolled, and stop accepting it for an
	// agent as soon as its own key is pinned.
	AgentKeys map[string]string `json:"agent_keys,omitempty"`
	// ApproverKey is the human approver's signing key, when this node is where
	// that human sits (SPEC 8). It is separate from SignKey because it signs a
	// different kind of thing: an approval is the person's decision, and the node
	// key is the machine's. A node without one cannot approve anything, and an
	// approval signed by any other key is not an approval.
	ApproverKey string `json:"approver_key,omitempty"`
}

// AgentKey returns the signing key pinned for agent on this node, if one is.
func (n Node) AgentKey(agent string) (string, bool) {
	if n.AgentKeys == nil {
		return "", false
	}
	k, ok := n.AgentKeys[agent]
	return k, ok
}

// HasAgent reports whether the roster gives this node the agent.
func (n Node) HasAgent(agent string) bool {
	for _, a := range n.Agents {
		if a == agent {
			return true
		}
	}
	return false
}

// Limits is the signed per-sender request budget of a node's peer listener
// (SPEC 3). Absent means the built-in default: 50 requests per second, burst
// 200. It travels in the signed roster because a budget a sender cannot verify
// is a budget the sender cannot trust: "slow down" and "broken" must mean the
// same thing on both ends.
type Limits struct {
	SenderRPS   int `json:"sender_rps,omitempty"`
	SenderBurst int `json:"sender_burst,omitempty"`
}

// Failover is present only on rosters the Mate signed while the Captain was unavailable.
type Failover struct {
	SignedOn        string `json:"signed_on"`
	CaptainLastSeen string `json:"captain_last_seen"`
	Reason          string `json:"reason"`
}

// Sig is one signature on a v2 roster envelope, naming the key that made it.
type Sig struct {
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"`
}

// Roster is the signed A2A roster.
//
// Two envelope versions are read. A v1 roster (RosterV absent or 1) carries a
// single coordinator signature in Sig and is accepted only to keep an
// existing deployment alive (SPEC 2). A v2 roster carries RosterV 2, an
// epoch, and at least two signatures in Sigs, from distinct keys of the
// three-key set (Keyring); the fields Sig and Sigs are never both meaningful.
type Roster struct {
	RosterV  int    `json:"roster_v,omitempty"`
	Schema   int    `json:"schema"`
	Seq      uint64 `json:"seq"`
	Prev     string `json:"prev"`
	IssuedAt string `json:"issued_at"`
	Epoch    uint64 `json:"epoch,omitempty"`
	Recovery bool   `json:"recovery,omitempty"`
	// Humans names the people the fleet recognises, top-level because a person
	// is not a property of a machine. Signed with the rest of the document,
	// like every other field; absent is legal and is the migration state.
	Humans   []Human   `json:"humans,omitempty"`
	Nodes    []Node    `json:"nodes"`
	Limits   *Limits   `json:"limits,omitempty"`
	Failover *Failover `json:"failover,omitempty"`
	// Supersedes names the branch tips a roster resolves when a node has
	// recorded a fork: exactly the hashes the fork record holds, both of
	// them. It is the only way out of a fork, and the reason is symmetry -
	// a roster that names one tip and not the other has silently picked a
	// branch, which is what a fork makes impossible to do correctly. Signed
	// like any other field, and v2 only.
	Supersedes []string `json:"supersedes,omitempty"`
	Sig        string   `json:"sig"` // v1: the one coordinator signature
	Sigs       []Sig    `json:"sigs,omitempty"`

	// Signers records which keys verified this document: for v2 the key ids
	// that signed it, for v1 the one coordinator key. Verification sets it;
	// it is never signed and never written to the envelope.
	Signers []string `json:"-"`
	// KeyOf records, per key id, the pinned public key whose signature
	// verified: the rotation accounting needs the key material, not the
	// label, to know which key signed a version (batch twenty-one, item 11).
	// Verification sets it; never signed, never written.
	KeyOf map[string]string `json:"-"`
	// PinOf records, per key id, which pin verified the signature: "current",
	// "next" (a declared successor mid-rotation) or "retired" (a key this node
	// rotated away from). Set by verification; never signed, never written.
	PinOf map[string]string `json:"-"`
}

// RosterV1 and RosterV2 are the envelope versions this implementation reads.
const (
	RosterV1 = 1
	RosterV2 = 2
)

// The key ids of the three-key set a v2 roster is signed from.
const (
	KeyCaptain  = "captain"  // the Captain's key (the coordinating host)
	KeyMate     = "mate"     // the Mate's key (the standby host)
	KeyRecovery = "recovery" // the offline recovery key, stored on no node
)

// Keyring is the set of public keys a node pins for roster verification. A v1
// roster needs only Captain (the pinned coordinator key); a v2 roster needs at
// least two of the three. A nil key is not pinned, and a signature naming it
// is refused rather than skipped.
//
// Rotation (batch fourteen, item 4): Next is the declared successor of a key,
// Retired a key this node has already rotated away from, and RotationStart when
// the successors were pinned. A successor may sign a roster; a retired key
// still verifies stored history - the chain below the rotation has to keep
// verifying, or a rotation would be a re-baseline - and signs nothing that
// becomes current. A zero RotationStart with a successor pinned means the
// window cannot be measured, which is treated as one that has run out.
type Keyring struct {
	Captain  ed25519.PublicKey
	Mate     ed25519.PublicKey
	Recovery ed25519.PublicKey

	CaptainNext, MateNext, RecoveryNext ed25519.PublicKey
	// Retired lists, per key id, every key this node has rotated away from.
	// They verify stored history and sign nothing that becomes current.
	Retired       map[string][]ed25519.PublicKey
	RotationStart time.Time
	// Now is the clock the rotation window is measured with; nil means
	// time.Now.
	Now func() time.Time
}

// RotationWindow is how long a key a rotation is moving away from may still
// sign a roster, measured from the moment its successor was pinned. It is the
// same 24 hours startcheck uses for the encryption key, with the same
// fail-closed ending: past it, a roster under the old key is refused, and a
// window that cannot be measured is treated as past.
const RotationWindow = 24 * time.Hour

// SuccessorWindowProblem is the fail-closed end of a roster-key rotation, as a
// start-up check: when a successor is pinned and the rotation was declared
// longer than RotationWindow ago, the rotation has stalled. The node must say
// which key and how long, and refuse to start, rather than run with a key that
// is past its signing window and a successor nobody ever installed. A zero
// RotationStart is not reported here: with no window to measure the old key is
// already refused as a candidate signature (candidateSignerProblem), and
// refusing to start would punish a node being provisioned.
func (k Keyring) SuccessorWindowProblem() error {
	var expired []string
	now := k.now()
	for _, id := range []string{KeyCaptain, KeyMate, KeyRecovery} {
		if !k.hasSuccessor(id) {
			continue
		}
		if k.RotationStart.IsZero() {
			continue
		}
		if elapsed := now.Sub(k.RotationStart); elapsed >= RotationWindow {
			expired = append(expired, fmt.Sprintf("%s: its successor was pinned %s ago (key_rotation_start %s), past the %s window",
				id, elapsed.Round(time.Minute), k.RotationStart.UTC().Format(time.RFC3339), RotationWindow))
		}
	}
	if len(expired) == 0 {
		return nil
	}
	return fmt.Errorf("the roster-key rotation has run out: %s; complete the rotation (install a roster the successor signed and remove the successor pins) before this node starts",
		strings.Join(expired, "; "))
}

// pin is one public key with the role it plays for a key id.
type pin struct {
	kind string // "retired", "current" or "next"
	key  ed25519.PublicKey
}

func (k Keyring) pinSet(id string) (current, next ed25519.PublicKey) {
	switch id {
	case KeyCaptain:
		return k.Captain, k.CaptainNext
	case KeyMate:
		return k.Mate, k.MateNext
	case KeyRecovery:
		return k.Recovery, k.RecoveryNext
	}
	return nil, nil
}

// retiredFor lists the keys this node retired for id, oldest first.
func (k Keyring) retiredFor(id string) []ed25519.PublicKey { return k.Retired[id] }

// pinsFor lists the keys a signature for id may verify under, the retired one
// first: a key that has been retired is classified as retired even while the
// config still names it current, because the record of the retirement is what
// decides which key signs new rosters.
func (k Keyring) pinsFor(id string) []pin {
	cur, next := k.pinSet(id)
	var out []pin
	for _, ret := range k.retiredFor(id) {
		if len(ret) == ed25519.PublicKeySize {
			out = append(out, pin{"retired", ret})
		}
	}
	if len(cur) == ed25519.PublicKeySize {
		out = append(out, pin{"current", cur})
	}
	if len(next) == ed25519.PublicKeySize {
		out = append(out, pin{"next", next})
	}
	return out
}

// verifyUnder reports which pin a signature verifies under, or ok=false.
func (k Keyring) verifyUnder(id string, msg, sig []byte) (kind string, ok bool) {
	kind, _, ok = k.verifyUnderKey(id, msg, sig)
	return kind, ok
}

// verifyUnderKey is verifyUnder with the key material that verified, because a
// quorum of labels is not a quorum of keys (batch twenty-one, item 2): two key
// ids can be pinned to the same public key, and then two signatures are one
// key signing twice.
func (k Keyring) verifyUnderKey(id string, msg, sig []byte) (kind string, key ed25519.PublicKey, ok bool) {
	for _, p := range k.pinsFor(id) {
		if ed25519.Verify(p.key, msg, sig) {
			return p.kind, p.key, true
		}
	}
	return "", nil, false
}

// hasSuccessor reports whether a declared successor is pinned for id.
func (k Keyring) hasSuccessor(id string) bool {
	_, next := k.pinSet(id)
	return len(next) == ed25519.PublicKeySize
}

func (k Keyring) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

func (k Keyring) key(id string) (ed25519.PublicKey, bool) {
	var p ed25519.PublicKey
	switch id {
	case KeyCaptain:
		p = k.Captain
	case KeyMate:
		p = k.Mate
	case KeyRecovery:
		p = k.Recovery
	}
	return p, len(p) == ed25519.PublicKeySize
}

// Signer is one private key offered to Sign, with the key id it signs as.
type Signer struct {
	KeyID string
	Key   ed25519.PrivateKey
}

// HasRecovery reports whether any signer is the offline recovery key: the key
// whose presence makes a roster a recovery roster, with its epoch rule.
func HasRecovery(signers []Signer) bool {
	for _, s := range signers {
		if s.KeyID == KeyRecovery {
			return true
		}
	}
	return false
}

// NextEpoch is the epoch a roster signed by signers must carry, given the
// version it supersedes (nil for the first). The routine pair leaves the epoch
// alone; any set that includes the offline recovery key raises it by exactly
// one, and the roster then has to carry recovery:true.
func NextEpoch(prev *Roster, signers []Signer) uint64 {
	var base uint64
	if prev != nil {
		base = prev.Epoch
	}
	if HasRecovery(signers) {
		return base + 1
	}
	return base
}

// Lookup returns the node entry with the given id.
func (r *Roster) Lookup(id string) (*Node, bool) {
	for i := range r.Nodes {
		if r.Nodes[i].ID == id {
			return &r.Nodes[i], true
		}
	}
	return nil, false
}

// Hash is the sha256 of the canonical signed document: the identical form the
// signatures cover, with both signature members removed, so a roster's identity
// does not depend on how it was signed or on a field no signature covers. It is
// what `prev` names and what a fork is recorded by (batch eleven, item 2: one
// canonical form, used for signing and for hashing, or two copies of one
// membership can look like two branches).
func Hash(raw []byte) (string, error) {
	c, err := canonicalForSignature(raw)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(c)
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

// renewalContentCanonical returns the canonical encoding of a roster document
// with only the envelope-only top-level fields removed: seq, prev, issued_at,
// sig and sigs. Every other member is content and is compared as signed.
func renewalContentCanonical(raw []byte) ([]byte, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, err
	}
	m, ok := x.(map[string]any)
	if !ok {
		return nil, errors.New("roster is not a JSON object")
	}
	delete(m, "seq")
	delete(m, "prev")
	delete(m, "issued_at")
	delete(m, "sig")
	delete(m, "sigs")
	return jcs.Encode(m)
}

// SameContent compares two authenticated roster documents by content: the two
// canonical encodings are equal after removing only the renewal envelope
// fields seq, prev, issued_at, sig and sigs. Any other field difference -
// nodes, agents, agent_keys, listen endpoints, humans, limits, failover,
// epoch, recovery, supersedes, schema, roster_v - is not a pure renewal. A
// document that cannot be decoded strictly is an error, never equal.
func SameContent(a, b []byte) (bool, error) {
	ca, err := renewalContentCanonical(a)
	if err != nil {
		return false, err
	}
	cb, err := renewalContentCanonical(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(ca, cb), nil
}

// signingBytes is the document a signature covers: the roster with every
// signature field empty. A v1 roster signs with Sig empty; a v2 roster signs
// with Sigs absent (and Sig empty, the field it inherits from v1).
func signingBytes(r *Roster) ([]byte, error) {
	c := *r
	c.Sig = ""
	c.Sigs = nil
	c.Signers = nil
	return json.Marshal(&c)
}

// canonicalForSignature is the canonical form the signatures cover: the
// document without either signature member. envelope.CanonicalRaw drops "sig"
// only, which is what envelopes have; a roster also has "sigs", and a
// signature never covers signatures.
func canonicalForSignature(raw []byte) ([]byte, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, err
	}
	m, ok := x.(map[string]any)
	if !ok {
		return nil, errors.New("roster is not a JSON object")
	}
	delete(m, "sig")
	delete(m, "sigs")
	return jcs.Encode(m)
}

// Sign sets seq, prev, issued_at and roster_v and signs the version with every
// key in signers. A v2 roster needs at least two signatures from distinct keys
// of the three-key set; Sign refuses any other set rather than produce a
// document no verifier will accept. The epoch and the recovery flag are taken
// from r as given - NextEpoch computes them - and are checked by the verifier,
// which is the authority.
func Sign(r *Roster, signers []Signer, prevRaw []byte, failover *Failover) ([]byte, error) {
	if err := checkSignerSet(signers); err != nil {
		return nil, err
	}
	r.RosterV = RosterV2
	r.Sig = "" // a v2 roster carries no v1 signature, not even an empty one with content
	r.Sigs = nil
	if err := setVersion(r, prevRaw, failover); err != nil {
		return nil, err
	}
	raw, err := signingBytes(r)
	if err != nil {
		return nil, err
	}
	c, err := canonicalForSignature(raw)
	if err != nil {
		return nil, err
	}
	sigs := make([]Sig, 0, len(signers))
	for _, sg := range signers {
		sigs = append(sigs, Sig{KeyID: sg.KeyID, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(sg.Key, c))})
	}
	sort.Slice(sigs, func(i, j int) bool { return sigs[i].KeyID < sigs[j].KeyID })
	r.Sigs = sigs
	return json.MarshalIndent(r, "", "  ")
}

// checkSignerSet enforces the shape of a v2 signing set: at least two keys,
// each a key of the three-key set, no key twice, no key material missing.
func checkSignerSet(signers []Signer) error {
	if len(signers) < 2 {
		return fmt.Errorf("roster: a v2 roster needs at least two signatures from the three-key set, got %d", len(signers))
	}
	seen := map[string]bool{}
	for _, s := range signers {
		switch s.KeyID {
		case KeyCaptain, KeyMate, KeyRecovery:
		default:
			return fmt.Errorf("roster: %q is not a key of the three-key set (%s, %s, %s)", s.KeyID, KeyCaptain, KeyMate, KeyRecovery)
		}
		if seen[s.KeyID] {
			return fmt.Errorf("roster: two signing keys named %q; a roster is never signed twice by one key", s.KeyID)
		}
		seen[s.KeyID] = true
		if len(s.Key) != ed25519.PrivateKeySize {
			return fmt.Errorf("roster: the signing key for %q is missing or not an Ed25519 private key", s.KeyID)
		}
	}
	return nil
}

// SignV1 signs a v1 roster: the envelope older deployments still read, with
// one coordinator signature and no epoch. It exists so an existing fleet can
// keep signing while it moves to v2; every verifier accepts it only until it
// holds a v2 roster (SPEC 2, transition rule).
func SignV1(r *Roster, sk ed25519.PrivateKey, prevRaw []byte, failover *Failover) ([]byte, error) {
	r.RosterV = 0
	r.Sigs = nil
	// A v1 document predates the epoch and the recovery flag: it carries
	// neither, so a signer that was handed them drops them rather than writing
	// a document a verifier must refuse (batch twenty-one, item 1).
	r.Epoch = 0
	r.Recovery = false
	r.Supersedes = nil
	if err := setVersion(r, prevRaw, failover); err != nil {
		return nil, err
	}
	raw, err := signingBytes(r)
	if err != nil {
		return nil, err
	}
	c, err := canonicalForSignature(raw)
	if err != nil {
		return nil, err
	}
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(sk, c))
	return json.MarshalIndent(r, "", "  ")
}

// The partial ceremony has no live view of the Captain. Check every entry
// point because a prepared file or signature can come from another machine.
var errPartialFailover = errors.New("roster: a failover note requires direct signing with --failover and a measured silence")

// Prepare fills the version fields of a v2 document - seq, prev, issued_at and
// the node order - and signs nothing. The two-party ceremony needs it: every
// signer must sign exactly the same bytes, so one machine prepares the document
// once and the file it writes is what every signer reads. Sign does the same
// work internally; this is that step on its own, and the output is byte for
// byte what Sign would sign.
func Prepare(r *Roster, prevRaw []byte) ([]byte, error) {
	if r.Failover != nil {
		return nil, errPartialFailover
	}
	r.RosterV = RosterV2
	r.Sig = ""
	r.Sigs = nil
	r.Signers = nil
	if err := setVersion(r, prevRaw, nil); err != nil {
		return nil, err
	}
	return json.MarshalIndent(r, "", "  ")
}

// PartialSignature is one signer's share of a v2 roster. It travels as its own
// file so the signing ceremony never moves a private key between machines: the
// keys of the three-key set live on different hosts, and a process that needs
// them in one directory quietly defeats the set (batch fourteen, item 3).
// DocHash is the identity of the canonical document the signature covers, so a
// signature offered over a different document is refused by name rather than
// silently dropped by the verifier later.
type PartialSignature struct {
	Version int    `json:"a2a_signature_v"`
	KeyID   string `json:"key_id"`
	DocHash string `json:"doc"`
	Sig     string `json:"sig"`
}

// SignPartial signs one key's share of a document prepared by Prepare. It
// never rewrites the document: the signature covers the canonical form of the
// bytes it was handed, which is the same form CombineSignatures emits and the
// same form Sign produces.
func SignPartial(raw []byte, sg Signer) ([]byte, error) {
	if sg.KeyID != KeyCaptain && sg.KeyID != KeyMate && sg.KeyID != KeyRecovery {
		return nil, fmt.Errorf("roster: %q is not a key of the three-key set (%s, %s, %s)", sg.KeyID, KeyCaptain, KeyMate, KeyRecovery)
	}
	if len(sg.Key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("roster: the signing key for %q is missing or not an Ed25519 private key", sg.KeyID)
	}
	r, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	if r.Failover != nil {
		return nil, errPartialFailover
	}
	if r.RosterV < RosterV2 {
		return nil, fmt.Errorf("roster: this document declares roster_v %d; two-party signing is the v2 ceremony, so prepare it first (a2a roster sign --prepare)", r.RosterV)
	}
	if r.Seq == 0 || r.IssuedAt == "" {
		return nil, errors.New("roster: the document carries no seq/issued_at; prepare it before any signer signs it (a2a roster sign --prepare), because every signer must sign the same bytes")
	}
	c, err := canonicalForSignature(raw)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(c)
	part := PartialSignature{
		Version: 1,
		KeyID:   sg.KeyID,
		DocHash: "sha256:" + hex.EncodeToString(h[:]),
		Sig:     base64.StdEncoding.EncodeToString(ed25519.Sign(sg.Key, c)),
	}
	return json.MarshalIndent(part, "", "  ")
}

// CombineSignatures assembles the partial signatures over raw into a v2 roster.
// Every signature is verified against the pinned key of the same id before
// anything is written, the signatures are ordered by key id so the same set in
// any order produces the same bytes, and the finished roster is verified as a
// verifier would. A partial file is not a roster and never becomes current: it
// carries no node list.
func CombineSignatures(raw []byte, parts [][]byte, kr Keyring) ([]byte, error) {
	r, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	if r.Failover != nil {
		return nil, errPartialFailover
	}
	if r.RosterV < RosterV2 {
		return nil, fmt.Errorf("roster: the document declares roster_v %d; a combined roster is a v2 roster", r.RosterV)
	}
	c, err := canonicalForSignature(raw)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(c)
	want := "sha256:" + hex.EncodeToString(h[:])
	seen := map[string]bool{}
	var sigs []Sig
	for i, b := range parts {
		var part PartialSignature
		if err := json.Unmarshal(b, &part); err != nil {
			return nil, fmt.Errorf("roster: signature file %d is not a partial signature: %w", i+1, err)
		}
		if part.Version != 1 {
			return nil, fmt.Errorf("roster: signature file %d names format version %d, and this build reads 1", i+1, part.Version)
		}
		if seen[part.KeyID] {
			return nil, fmt.Errorf("roster: two partial signatures by %q; a roster is signed once by each key", part.KeyID)
		}
		seen[part.KeyID] = true
		if part.DocHash != want {
			return nil, fmt.Errorf("roster: the signature by %q covers %s and this document is %s; the signers signed different documents", part.KeyID, part.DocHash, want)
		}
		if len(kr.pinsFor(part.KeyID)) == 0 {
			return nil, fmt.Errorf("roster: a partial signature names key %q, which is not pinned for this ceremony", part.KeyID)
		}
		sig, err := base64.StdEncoding.DecodeString(part.Sig)
		if err != nil {
			return nil, fmt.Errorf("roster: the signature by %q is badly encoded", part.KeyID)
		}
		kind, ok := kr.verifyUnder(part.KeyID, c, sig)
		if !ok {
			return nil, fmt.Errorf("roster: the signature by %q does not verify under the pinned %s key", part.KeyID, part.KeyID)
		}
		if kind == "retired" {
			return nil, fmt.Errorf("roster: the partial signature by %q is under a key this node retired (roster/rotation.json); a retired key signs nothing that becomes current", part.KeyID)
		}
		sigs = append(sigs, Sig{KeyID: part.KeyID, Sig: part.Sig})
	}
	if len(sigs) < 2 {
		return nil, fmt.Errorf("roster: a v2 roster needs at least two signatures from the three-key set, got %d", len(sigs))
	}
	sort.Slice(sigs, func(i, j int) bool { return sigs[i].KeyID < sigs[j].KeyID })
	r.Sigs = sigs
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	if _, err := Verify(out, kr); err != nil {
		return nil, err
	}
	return out, nil
}

// setVersion fills seq, prev, issued_at, the node order and the endpoint rule
// that both envelope versions share.
func setVersion(r *Roster, prevRaw []byte, failover *Failover) error {
	r.Schema = 1
	r.Seq = 1
	r.Prev = ""
	if prevRaw != nil {
		p, err := Parse(prevRaw)
		if err != nil {
			return err
		}
		if r.Prev, err = Hash(prevRaw); err != nil {
			return err
		}
		r.Seq = p.Seq + 1
	}
	r.Failover = failover
	r.IssuedAt = ids.Now()
	sort.Slice(r.Nodes, func(i, j int) bool { return r.Nodes[i].ID < r.Nodes[j].ID })
	for i := range r.Nodes {
		if r.Nodes[i].Listen == nil {
			r.Nodes[i].Listen = []string{}
		}
	}
	// Never sign what every verifier will refuse.
	if err := CheckEndpoints(r); err != nil {
		return err
	}
	return CheckHumans(r)
}

// Parse decodes a roster without verifying it, through the canonicaliser's
// parser: a member name that is not an exact match, a member used twice, and
// a number that is not an integer in the safe range are refused, so this
// decoder and the signed bytes cannot be read two ways.
func Parse(raw []byte) (*Roster, error) {
	var r Roster
	if err := jcs.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// ValidateEndpoint is the rule for a listen address in a roster: an absolute
// https origin. The scheme must be https (any letter case), the host must be
// present, and there must be no credentials, no fragment and no query. Only
// https is protected by the SPKI pin, and the signed request and its body go
// wherever the address says.
func ValidateEndpoint(s string) error {
	if s == "" || strings.TrimSpace(s) != s {
		return errors.New("empty, or with spaces around it")
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("not a valid URL (%v)", err)
	}
	switch {
	case !strings.EqualFold(u.Scheme, "https"):
		return fmt.Errorf("the scheme is %q, it must be https", u.Scheme)
	case u.Hostname() == "":
		return errors.New("no host")
	case u.User != nil:
		return errors.New("credentials in the address")
	case u.Fragment != "" || strings.Contains(s, "#"):
		return errors.New("a fragment in the address")
	case u.RawQuery != "" || u.ForceQuery:
		return errors.New("a query in the address")
	}
	return nil
}

// CheckEndpoints applies ValidateEndpoint to every listen address in r and
// names the first offender. Observers are not checked: they are not dialled by
// this code (nothing reads the field) and their format is not fixed.
func CheckEndpoints(r *Roster) error {
	for _, n := range r.Nodes {
		for _, l := range n.Listen {
			if err := ValidateEndpoint(l); err != nil {
				return fmt.Errorf("roster: node %q: listen address %q is not acceptable: %v", n.ID, l, err)
			}
		}
	}
	return nil
}

// candidateSignerProblem applies the rotation rules to a document offered as a
// version this node could take (batch fourteen, item 4). A signature that
// verifies only under a retired key signs nothing that becomes current,
// although it still verifies stored history. A signature under the key a
// rotation is moving away from is accepted only inside RotationWindow from the
// moment its successor was pinned; past it - or when the window cannot be
// measured - it is refused. That is the same fail-closed ending the
// encryption-key rotation uses, for the same reason: a permanent warning is a
// permanent hole.
func candidateSignerProblem(r *Roster, kr Keyring) error {
	for id, kind := range r.PinOf {
		switch kind {
		case "retired":
			return fmt.Errorf("roster: the signature by %q verifies only under a key this node retired (roster/rotation.json); a retired key signs nothing that becomes current", id)
		case "current":
			if !kr.hasSuccessor(id) {
				continue
			}
			if kr.RotationStart.IsZero() {
				return fmt.Errorf("roster: the signature by %q is under the key this node is rotating away from, and the moment that began cannot be read: a window that cannot be measured is treated as one that has run out", id)
			}
			now := kr.now()
			// A start time ahead of the clock is not a long window, it is a
			// clock that disagrees with the config: the window has not begun,
			// and reading it as "zero elapsed" would extend the old key's
			// signing for as long as the skew lasts (batch twenty-one, item 13).
			if kr.RotationStart.After(now) {
				return fmt.Errorf("roster: the signature by %q is under the key this node is rotating away from, and key_rotation_start (%s) is %s in the future: clock skew is not an extension of the signing window, so the roster is refused until the window has begun",
					id, kr.RotationStart.UTC().Format(time.RFC3339), kr.RotationStart.Sub(now).Round(time.Minute))
			}
			if elapsed := now.Sub(kr.RotationStart); elapsed >= RotationWindow {
				return fmt.Errorf("roster: the signature by %q is under the key this node is rotating away from: the rotation began %s ago, and a key signs for %s from there",
					id, elapsed.Round(time.Minute), RotationWindow)
			}
		}
	}
	return nil
}

// Verify checks the roster signatures (one coordinator signature for v1, at
// least two from distinct keys of the set for v2) and the endpoint rule. It is
// what a candidate roster must pass to become current. The returned roster
// records which keys signed it in Signers.
//
// It also refuses a roster whose signed configuration cannot be used: an
// unusable limits block, an agent name that is not a short lowercase name, or
// the same agent listed on two nodes or twice on one. Those are refusals of the
// document, not clampings of it: a node that silently used a different budget,
// or a different agent list, than the document says would be enforcing
// something nobody signed.
func Verify(raw []byte, kr Keyring) (*Roster, error) {
	r, err := verifySignature(raw, kr)
	if err != nil {
		return nil, err
	}
	if err := candidateSignerProblem(r, kr); err != nil {
		return nil, err
	}
	if err := checkDocument(r); err != nil {
		return nil, err
	}
	return r, nil
}

// checkDocument applies the rules about the signed configuration itself: the
// endpoint rule, a usable limits block, and an agent list a bearer scope can be
// matched against. It is one function so that every path which makes a roster
// current runs the same checks (batch eleven, item 5): a roster offered as a
// file and the same roster carried inside a segment are the same document and
// must be refused for the same reason.
func checkDocument(r *Roster) error {
	if err := CheckEndpoints(r); err != nil {
		return err
	}
	if err := CheckLimits(r); err != nil {
		return err
	}
	if err := CheckAgents(r); err != nil {
		return err
	}
	return CheckHumans(r)
}

// CheckLimits refuses a signed limits block that is not a usable budget.
func CheckLimits(r *Roster) error {
	if r.Limits == nil {
		return nil
	}
	l := r.Limits.Budget()
	if !l.Valid() {
		return fmt.Errorf("roster: the limits block (sender_rps %d, sender_burst %d) is not a usable budget: "+
			"rate must be 1..100000 and burst 1..1000000", r.Limits.SenderRPS, r.Limits.SenderBurst)
	}
	return nil
}

// Budget is the per-sender request budget the roster configures, with the
// built-in default for any field it leaves out.
func (l *Limits) Budget() quota.Limits {
	b := quota.Default()
	if l == nil {
		return b
	}
	if l.SenderRPS != 0 {
		b.Rate = l.SenderRPS
	}
	if l.SenderBurst != 0 {
		b.Burst = l.SenderBurst
	}
	return b
}

var agentNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// CheckAgents refuses an agent list that a bearer scope could not be matched
// against: a name that is not a short lowercase name, the same agent twice on
// one node, or the same agent on two nodes (a token scoped to it would then
// name two hosts, and the scope would not be a scope).
func CheckAgents(r *Roster) error {
	seen := map[string]string{}
	for _, n := range r.Nodes {
		own := map[string]bool{}
		for _, a := range n.Agents {
			if !agentNameRe.MatchString(a) {
				return fmt.Errorf("roster: node %q lists agent %q, which is not a short lowercase name", n.ID, a)
			}
			if own[a] {
				return fmt.Errorf("roster: node %q lists agent %q twice", n.ID, a)
			}
			own[a] = true
			if other, dup := seen[a]; dup {
				return fmt.Errorf("roster: agent %q is listed on both %q and %q; a bearer scope must name one node", a, other, n.ID)
			}
			seen[a] = n.ID
		}
		// Agent keys, batch nineteen: a pinned key must be a key, and it must be
		// for an agent this node is actually given. A pin for an agent nobody
		// hosts is a claim nothing can honour.
		names := make([]string, 0, len(n.AgentKeys))
		for a := range n.AgentKeys {
			names = append(names, a)
		}
		sort.Strings(names)
		for _, a := range names {
			if !agentNameRe.MatchString(a) {
				return fmt.Errorf("roster: node %q pins a key for agent %q, which is not a short lowercase name", n.ID, a)
			}
			if !own[a] {
				return fmt.Errorf("roster: node %q pins a key for agent %q, which its agent list does not name", n.ID, a)
			}
			k := n.AgentKeys[a]
			pub, err := identity.ParseSignKey(k)
			if err != nil {
				return fmt.Errorf("roster: node %q pins %q for agent %q: %v", n.ID, k, a, err)
			}
			// One agent key per agent, and no agent's key may be the host key:
			// a pin equal to the host key would say "this agent is the host",
			// which is the thing per-agent keys exist to stop.
			if identity.SignKeyString(pub) == n.SignKey {
				return fmt.Errorf("roster: node %q pins its own host key for agent %q; an agent's key must be its own", n.ID, a)
			}
		}
	}
	return nil
}

// humanIDRe is the shape a human principal id must have. Ids are lowercase
// because they appear in bearer scopes (human:mark) and in the guard's flat
// principal list, where a case-folded match would quietly make two ids one.
var humanIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)

// ValidHumanID reports whether id can name a person in the roster.
func ValidHumanID(id string) bool { return humanIDRe.MatchString(id) }

// ParseHumanSignKey accepts a human principal's public key in either form the
// design allows: the roster's own "ed25519:<hex>" and a bare standard-base64
// Ed25519 key. It returns the key, so a caller can normalise what it stores.
func ParseHumanSignKey(s string) (ed25519.PublicKey, error) {
	if pub, err := identity.ParseSignKey(s); err == nil {
		return pub, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("bad human sign_key %q: want ed25519:<hex> or base64 of 32 bytes", s)
	}
	return ed25519.PublicKey(b), nil
}

// CheckHumans refuses a humans section a bearer scope or the guard cannot use:
// an id that is not a short lowercase id, the same id twice, a home the
// document does not name as a node, or a sign_key that is not a key. An absent
// or empty section is legal: it is the migration state, and a roster without
// one verifies exactly as it did before this section existed.
func CheckHumans(r *Roster) error {
	nodes := make(map[string]bool, len(r.Nodes))
	for _, n := range r.Nodes {
		nodes[n.ID] = true
	}
	seen := make(map[string]bool, len(r.Humans))
	for _, h := range r.Humans {
		if !humanIDRe.MatchString(h.ID) {
			return fmt.Errorf("roster: human id %q is not a short lowercase id (lowercase letters, digits, dash, underscore; 2-32 characters)", h.ID)
		}
		if seen[h.ID] {
			return fmt.Errorf("roster: human %q is listed twice", h.ID)
		}
		seen[h.ID] = true
		if h.Home != "" && !nodes[h.Home] {
			return fmt.Errorf("roster: human %q names home %q, which is not a node of this roster", h.ID, h.Home)
		}
		if h.SignKey != "" {
			if _, err := ParseHumanSignKey(h.SignKey); err != nil {
				return fmt.Errorf("roster: human %q: %v", h.ID, err)
			}
		}
	}
	return nil
}

// verifySignature checks only the signatures, not the endpoint rule. It is
// used for versions that are history (intermediate versions of a chain, and
// the current roster read back at start-up), which are never dialled by being
// merely present; a roster accepted before the endpoint rule existed must
// still load, so that a corrected one can be installed over it.
//
// A v1 roster is signed by the pinned coordinator key alone. A v2 roster is
// signed by at least two distinct keys of the three-key set, every one of them
// pinned here; one signature is never enough, two signatures from one key are
// refused, and a signature naming a key this node does not pin is refused
// rather than passed over. The keys that verified are recorded on the roster.
func verifySignature(raw []byte, kr Keyring) (*Roster, error) {
	r, err := Parse(raw)
	if err != nil {
		// A partial signature is a file the ceremony produces; handed to a
		// verifier it should say what it is, not fail as a malformed roster.
		var part PartialSignature
		if json.Unmarshal(raw, &part) == nil && part.Version == 1 && part.KeyID != "" {
			return nil, fmt.Errorf("roster: this file is a partial signature by %q, not a roster; combine it with the other shares first (a2a roster sign --combine)", part.KeyID)
		}
		return nil, err
	}
	c, err := canonicalForSignature(raw)
	if err != nil {
		return nil, err
	}
	switch r.RosterV {
	case 0, RosterV1:
		// A v1 document predates the epoch and the recovery flag. Accepting one
		// that carries either would be reading the fields as if they meant
		// something: the single-signature exception must not become a way to
		// raise the epoch a later v2 roster inherits (batch twenty-one, item 1).
		if r.Epoch != 0 || r.Recovery {
			return nil, fmt.Errorf("roster seq %d is a v1 roster (one signature) and carries epoch %d / recovery %v: a v1 document carries neither, and a v1 document that carries one is refused rather than read", r.Seq, r.Epoch, r.Recovery)
		}
		sig, err := base64.StdEncoding.DecodeString(r.Sig)
		if err != nil {
			return nil, errors.New("roster: bad signature encoding")
		}
		if len(kr.pinsFor(KeyCaptain)) == 0 {
			return nil, errors.New("roster: no coordinator key is pinned, so no roster can be verified")
		}
		kind, pub, ok := kr.verifyUnderKey(KeyCaptain, c, sig)
		if !ok {
			return nil, errors.New("roster: not signed by the pinned coordinator key")
		}
		r.Signers = []string{KeyCaptain}
		r.PinOf = map[string]string{KeyCaptain: kind}
		r.KeyOf = map[string]string{KeyCaptain: keyText(pub)}
		return r, nil
	case RosterV2:
		if len(r.Sigs) < 2 {
			return nil, fmt.Errorf("roster: a v2 roster needs at least two signatures from the three-key set, got %d", len(r.Sigs))
		}
		seen := map[string]bool{}
		pins := map[string]string{}
		keyOf := map[string]string{}
		// A quorum of labels is not a quorum of keys (batch twenty-one, item 2):
		// two key ids may be pinned to the same public key, and then two labels
		// are one key signing once. Count the key material, not the names.
		under := map[string]string{}
		var signers []string
		for _, s := range r.Sigs {
			if seen[s.KeyID] {
				return nil, fmt.Errorf("roster: two signatures from the same key %q; a roster needs two distinct keys", s.KeyID)
			}
			seen[s.KeyID] = true
			if len(kr.pinsFor(s.KeyID)) == 0 {
				return nil, fmt.Errorf("roster: a signature names key %q, which this node does not pin", s.KeyID)
			}
			b, err := base64.StdEncoding.DecodeString(s.Sig)
			if err != nil {
				return nil, fmt.Errorf("roster: the signature by %q is badly encoded", s.KeyID)
			}
			kind, pub, ok := kr.verifyUnderKey(s.KeyID, c, b)
			if !ok {
				return nil, fmt.Errorf("roster: the signature by %q does not verify", s.KeyID)
			}
			if other, dup := under[keyText(pub)]; dup {
				return nil, fmt.Errorf("roster: the signatures by %q and %q verify under the same key; two labels are not two keys, so this roster has one signer, not two", other, s.KeyID)
			}
			under[keyText(pub)] = s.KeyID
			pins[s.KeyID] = kind
			keyOf[s.KeyID] = keyText(pub)
			signers = append(signers, s.KeyID)
		}
		if len(under) < 2 {
			return nil, fmt.Errorf("roster: a v2 roster needs two distinct keys, and these %d signatures verify under %d", len(r.Sigs), len(under))
		}
		if seen[KeyRecovery] != r.Recovery {
			return nil, fmt.Errorf("roster: the recovery flag is %v but the offline recovery key %s sign it; a roster the recovery key signs carries recovery:true, and no other roster may claim it",
				r.Recovery, map[bool]string{true: "did not", false: "did"}[seen[KeyRecovery]])
		}
		r.Signers = signers
		r.PinOf = pins
		r.KeyOf = keyOf
		return r, nil
	default:
		return nil, fmt.Errorf("roster: roster_v %d is not an envelope version this node reads (it reads %d and %d)", r.RosterV, RosterV1, RosterV2)
	}
}

// signerIDs reports the keys that signed r, read from the signed document
// (Sigs), not from the Signers annotation. Signers is filled only by a
// verifier; a reader that re-derives the chain from the bytes on disk (a2a
// doctor) parses without verifying, so Signers stays empty there. Reading the
// document makes the one decision independent of how the caller got the roster,
// which is what keeps the installer and doctor from ever disagreeing.
func signerIDs(r *Roster) map[string]bool {
	m := make(map[string]bool, len(r.Sigs))
	for _, s := range r.Sigs {
		m[s.KeyID] = true
	}
	return m
}

// TransitionProblem exposes the transition rules to readers that re-derive
// them (a2a doctor walks the stored history): it is the same function the
// installer applies, not a second copy. It reads the signer set from the
// signed document, so a candidate parsed from stored bytes (whose Signers a
// verifier has not filled) is classified exactly as the installer classifies
// it.
func TransitionProblem(base, cand *Roster) error { return checkTransition(base, cand) }

// checkTransition applies the acceptance rules that tie a candidate to the
// version it supersedes; base is nil when this node holds no roster yet.
//
// The v1 exception: a v1 roster (one coordinator signature) is accepted only
// while this node's own roster is v1, so an existing deployment keeps running;
// once this node holds a v2 roster the exception is gone and a v1 roster is
// refused. A node that holds no roster refuses a v1 roster outright: the
// exception exists to keep a running deployment moving, and a fresh node has no
// such deployment - accepting one signature there would let a single captain
// signature install membership, including another node's signing key, TLS pin
// and endpoints (batch eleven, item 1). There is no bootstrap flag: a fresh
// node is installed with a v2 roster.
//
// The epoch rule: a roster signed by the routine pair carries the epoch this
// node already holds, and a roster the offline recovery key signed - the
// recovery path with the Mate, or the emergency path with the Captain -
// carries exactly one more. A recovery roster therefore cannot be replayed:
// its epoch is no longer greater than the stored one. The same rule governs a
// roster that resolves a fork (see resolvesFork): a resolution at the recorded
// epoch is the routine pair's, and a resolution the offline key signed raises
// the epoch like any other recovery roster.
func checkTransition(base, cand *Roster) error {
	var baseEpoch uint64
	baseV := 0
	if base != nil {
		baseEpoch, baseV = base.Epoch, base.RosterV
	}
	if cand.RosterV < RosterV2 {
		if base == nil {
			return fmt.Errorf("roster seq %d is a v1 roster (one signature) and this node holds no roster: "+
				"a fresh node accepts nothing on one signature; install a v2 roster signed by two keys", cand.Seq)
		}
		if baseV >= RosterV2 {
			return fmt.Errorf("roster seq %d is a v1 roster (one signature) and this node holds a v2 roster (epoch %d): the v1 exception is over, sign it with two keys", cand.Seq, baseEpoch)
		}
		return nil
	}
	if signerIDs(cand)[KeyRecovery] {
		if cand.Epoch == baseEpoch+1 {
			return nil
		}
		if cand.Epoch <= baseEpoch {
			return fmt.Errorf("roster seq %d: a recovery roster carries epoch %d, which is not greater than the epoch this node holds (%d); it raises the epoch by exactly one, and a recovery roster is accepted once", cand.Seq, cand.Epoch, baseEpoch)
		}
		return fmt.Errorf("roster seq %d: a recovery roster carries epoch %d, but this node holds epoch %d; a recovery roster raises the epoch by exactly one", cand.Seq, cand.Epoch, baseEpoch)
	}
	if cand.Epoch != baseEpoch {
		return fmt.Errorf("roster seq %d: a roster signed by the routine pair carries epoch %d, but this node holds epoch %d; only the offline recovery key may raise the epoch", cand.Seq, cand.Epoch, baseEpoch)
	}
	return nil
}

// ForkInfo is the persisted hard-stop record: the version this node held and
// the different version offered at the same place, both by hash, and the epoch
// both branches were at. While it stands, no roster is accepted that does not
// declare both hashes superseded at the same epoch.
//
// Since batch twenty-one, item 7 it also carries the competing document itself:
// its position, its identity and its signed bytes. A marker that named two
// hashes left the operator holding one branch and a hash, and the next reader
// could not adjudicate without the original file.
type ForkInfo struct {
	Seq    uint64   `json:"seq"`
	Hashes []string `json:"hashes"`
	Epoch  uint64   `json:"epoch,omitempty"`
	Since  string   `json:"since"`
	// CompetitorSeq is the sequence the competing document carries (it may be
	// below Seq when the other branch is behind); Competitor is its signed
	// bytes, base64 in the record, and CompetitorHash its identity.
	CompetitorSeq  uint64 `json:"competitor_seq,omitempty"`
	CompetitorHash string `json:"competitor_hash,omitempty"`
	Competitor     []byte `json:"competitor,omitempty"`
}

// Adjudicate re-verifies the competing document the marker carries: a reader
// holding nothing but fork.json and the pinned keys can say which two documents
// disagreed, and at which sequence, without the file that raised the fork
// (batch twenty-one, item 7). A record written by an older build carries no
// bytes, and says so rather than pretending to have them.
func (f *ForkInfo) Adjudicate(kr Keyring) (*Roster, error) {
	if len(f.Competitor) == 0 {
		return nil, errors.New("the fork record carries no competing document: it was written before the record kept one, so the file that raised the fork is the only copy")
	}
	r, err := verifySignature(f.Competitor, kr)
	if err != nil {
		return nil, fmt.Errorf("the competing document in the fork record does not authenticate: %w", err)
	}
	h := mustHash(f.Competitor)
	if f.CompetitorHash != "" && h != f.CompetitorHash {
		return nil, fmt.Errorf("the competing document in the fork record is %s, and the record names %s", h, f.CompetitorHash)
	}
	if len(f.Hashes) > 1 && h != f.Hashes[len(f.Hashes)-1] {
		return nil, fmt.Errorf("the competing document in the fork record is %s, and the recorded second tip is %s", h, f.Hashes[len(f.Hashes)-1])
	}
	if f.CompetitorSeq != 0 && r.Seq != f.CompetitorSeq {
		return nil, fmt.Errorf("the competing document in the fork record is seq %d, and the record names seq %d", r.Seq, f.CompetitorSeq)
	}
	return r, nil
}

// Set reports the branch tips as an unordered set, which is how a resolving
// roster is compared against them.
func (f *ForkInfo) Set() map[string]bool {
	m := map[string]bool{}
	for _, h := range f.Hashes {
		m[h] = true
	}
	return m
}

// Resolution is a fork that was resolved: which two tips were declared dead,
// at which epoch, and by which roster. It is kept forever so the jump is
// visible in the history walk rather than looking like a broken chain.
type Resolution struct {
	Seq            uint64   `json:"seq"`   // the version both branches were at
	Tips           []string `json:"tips"`  // the two branch tip hashes
	Epoch          uint64   `json:"epoch"` // the epoch both branches were at
	At             string   `json:"at"`
	Resolution     uint64   `json:"resolution"`      // seq of the resolving roster
	ResolutionHash string   `json:"resolution_hash"` // its hash
}

type resolutionsFile struct {
	Resolutions []Resolution `json:"resolutions"`
}

// Baseline is the record an in-place upgrade leaves when the older chain no
// longer links, because the signed form (and with it every roster's identity)
// changed between builds. It names the marker version - the baseline roster,
// a normal two-key roster that is now the oldest trusted version - the
// sequence at which verification first failed, the two identities that
// disagreed, why the operator re-baselined, who signed the baseline roster and
// when.
//
// The chain is trusted from Seq forward, and nothing below Seq is walked: the
// links it was held together by are exactly what stopped verifying. The record
// is the audit of the jump, not a second history; the old files stay on disk,
// unmodified, so an auditor can still read them.
type Baseline struct {
	Seq            uint64   `json:"seq"`             // the baseline roster's sequence (the new root)
	Hash           string   `json:"hash"`            // its identity; binds the record to a signed version
	FailedSeq      uint64   `json:"failed_seq"`      // the sequence at which verification first failed
	ExpectedParent string   `json:"expected_parent"` // the parent hash the version at FailedSeq+1 named
	StoredHash     string   `json:"stored_hash"`     // the identity the store computed for FailedSeq
	Why            string   `json:"why"`
	Signers        []string `json:"signers"`
	At             string   `json:"at"`
	// InstalledHash is the identity of the baseline roster as it was signed,
	// and ReadbackHash the identity read back from the store after the install
	// (batch twenty-one, item 9). The record is authoritative only when the
	// two agree: a baseline that rests on "the install said yes" could explain
	// a jump that never happened.
	InstalledHash string `json:"installed_hash,omitempty"`
	ReadbackHash  string `json:"readback_hash,omitempty"`
}

type baselinesFile struct {
	Baselines []Baseline `json:"baselines"`
}

// RotationRecord is this node's local record of a completed key rotation: the
// key that stopped signing, the successor that signed the roster which retired
// it, the version that successor first signed, and when. From that version on
// the old key still verifies stored history - the chain below a rotation has to
// keep verifying - and signs nothing that becomes current.
type RotationRecord struct {
	KeyID     string `json:"key_id"`
	Retired   string `json:"retired"`
	Successor string `json:"successor"`
	Seq       uint64 `json:"seq"`
	At        string `json:"at"`
}

type rotationsFile struct {
	Rotations []RotationRecord `json:"rotations"`
}

// BootstrapRoot is the record a node writes when it installs its first roster:
// the sequence it bootstrapped from and the identity of that version (batch
// twenty-one, item 3). It turns "where this node started" into a fact on disk:
// a node joining an existing chain names the position it joins, and the record
// of where it began is not rewritten afterwards.
type BootstrapRoot struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
	At   string `json:"at,omitempty"`
}

// Store is this node's accepted roster state under dataDir/roster.
type Store struct {
	dir          string
	kr           Keyring
	mu           sync.Mutex
	cur          *Roster
	raw          []byte
	fork         *ForkInfo
	baseline     *Baseline      // the newest re-baseline whose version is on disk
	bootstrap    *BootstrapRoot // the version this node started from, once it holds one
	bootstrapSeq uint64         // the sequence a node with no roster names before its first install
	rotated      []RotationRecord
	recovery     *recoverystate.State
}

// keyText is how a public key is written in a rotation record: the same
// ed25519:<hex> text the config pins and the spec use.
func keyText(p ed25519.PublicKey) string {
	if len(p) != ed25519.PublicKeySize {
		return ""
	}
	return "ed25519:" + hex.EncodeToString(p)
}

func parseKeyText(s string) (ed25519.PublicKey, error) {
	t, ok := strings.CutPrefix(s, "ed25519:")
	if !ok {
		return nil, fmt.Errorf("%q is not an ed25519 public key (ed25519:<hex>)", s)
	}
	b, err := hex.DecodeString(t)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%q is not an ed25519 public key (ed25519:<hex>)", s)
	}
	return ed25519.PublicKey(b), nil
}

// loadBootstrap reads roster/bootstrap.json, the record of the version this
// node started from (batch twenty-one, item 3). A missing file is the normal
// state of a node that has never installed a roster; a file that cannot be read
// or parsed refuses the open, because a node that cannot read where it started
// must not guess (it would then refuse its own history, or accept a foreign
// chain).
func (s *Store) loadBootstrap() error {
	path := filepath.Join(s.dir, "bootstrap.json")
	var rec BootstrapRoot
	err := fsutil.ReadJSON(path, &rec)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("roster/bootstrap.json cannot be read: %w", err)
	}
	if rec.Seq == 0 || rec.Hash == "" {
		return fmt.Errorf("roster/bootstrap.json names seq %d and hash %q; a bootstrap record names the version this node started from", rec.Seq, rec.Hash)
	}
	s.bootstrap = &rec
	s.bootstrapSeq = rec.Seq
	return nil
}

// bootstrapSeqValue is the sequence this node names as its first roster, for
// callers that already hold s.mu.
func (s *Store) bootstrapSeqValue() uint64 {
	if s.bootstrapSeq != 0 {
		return s.bootstrapSeq
	}
	return 1
}

// BootstrapSeq is the sequence this node names as its first roster: the
// recorded bootstrap, if it has one, and 1 (the genesis) until then.
func (s *Store) BootstrapSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bootstrapSeqValue()
}

// SetBootstrapSeq names the sequence a node with no roster will bootstrap from
// (batch twenty-one, item 3). It is only meaningful before the first install: a
// node that already holds - or already started from - a roster cannot be told
// afterwards where it began, because that would rewrite the root its history is
// checked against.
func (s *Store) SetBootstrapSeq(seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq == 0 {
		return errors.New("roster: the bootstrap sequence must be 1 or higher")
	}
	if s.cur != nil {
		return fmt.Errorf("roster: this node already holds seq %d and started from seq %d; the bootstrap sequence is named before the first install, not after", s.cur.Seq, s.bootstrapSeqValue())
	}
	if s.bootstrap != nil {
		return fmt.Errorf("roster: this node already recorded its bootstrap at seq %d; the sequence it started from is not rewritten", s.bootstrap.Seq)
	}
	s.bootstrapSeq = seq
	return nil
}

// bootstrapProblemLocked is the rule a node with no roster applies to its first
// document (batch twenty-one, item 3): the document must sit at the sequence
// the node names as its bootstrap, and a document that is not the genesis must
// name a predecessor - a node joining an existing chain joins a chain that
// already exists, and a document at seq N with no prev is a fabricated root.
func (s *Store) bootstrapProblemLocked(cand *Roster) error {
	want := s.bootstrapSeqValue()
	if cand.Seq != want {
		return fmt.Errorf("roster seq %d: this node holds no roster and bootstraps from seq %d; a document at seq %d declares no such position here, so it is refused (name the sequence this node joins, if it is joining an existing chain)", cand.Seq, want, cand.Seq)
	}
	if cand.Seq > 1 && cand.Prev == "" {
		return fmt.Errorf("roster seq %d: a node bootstrapping at seq %d joins a chain that already exists, and this document names no predecessor (empty prev); refused", cand.Seq, want)
	}
	return nil
}

// loadRotations reads roster/rotation.json and pins the retired keys it names,
// so stored history keeps verifying and no candidate under them is accepted. A
// record that cannot be read or parsed is a refused start naming the file: a
// node that forgets which keys it retired would go on accepting them.
func (s *Store) loadRotations() error {
	path := filepath.Join(s.dir, "rotation.json")
	var f rotationsFile
	err := fsutil.ReadJSON(path, &f)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("roster/rotation.json cannot be read: %w", err)
	}
	for _, rec := range f.Rotations {
		ret, err := parseKeyText(rec.Retired)
		if err != nil {
			return fmt.Errorf("roster/rotation.json: retired key of %q: %w", rec.KeyID, err)
		}
		succ, err := parseKeyText(rec.Successor)
		if err != nil {
			return fmt.Errorf("roster/rotation.json: successor of %q: %w", rec.KeyID, err)
		}
		if len(succ) != ed25519.PublicKeySize {
			return fmt.Errorf("roster/rotation.json: the record for %q names no successor", rec.KeyID)
		}
		switch rec.KeyID {
		case KeyCaptain, KeyMate, KeyRecovery:
		default:
			return fmt.Errorf("roster/rotation.json: %q is not a key of the three-key set", rec.KeyID)
		}
		if s.kr.Retired == nil {
			s.kr.Retired = map[string][]ed25519.PublicKey{}
		}
		s.kr.Retired[rec.KeyID] = append(s.kr.Retired[rec.KeyID], ret)
	}
	s.rotated = f.Rotations
	return nil
}

// rotationRecordedLocked reports whether this node has already written down the
// rotation of id from cur to next. Caller holds s.mu.
func (s *Store) rotationRecordedLocked(id string, cur, next ed25519.PublicKey) bool {
	for _, r := range s.rotated {
		if r.KeyID == id && r.Successor == keyText(next) {
			return true
		}
	}
	for _, r := range s.kr.retiredFor(id) {
		if r.Equal(cur) {
			return true
		}
	}
	return false
}

// rotationRecordsLocked works out every retirement the run of versions
// completes, before anything is published (batch twenty-one, items 11, 12 and
// 13). Every version in the run is passed through the rotation accounting, not
// only the one that becomes current: a rotation that happened in between is an
// event in the chain, and a chain whose account of it is missing is a chain the
// node cannot reproduce. A version signed by a key this node has retired, and a
// pin state that cannot be written down, are refusals - not quiet skips, which
// is how an old key stayed accepted forever. Caller holds s.mu.
func (s *Store) rotationRecordsLocked(versions []*Roster) ([]RotationRecord, error) {
	var out []RotationRecord
	rotated := map[string]uint64{}
	// What this run itself retires: a version above the retirement signed by
	// the key the run just retired is a chain that disagrees with its own
	// accounting, and it is refused (item 11).
	retiredHere := map[string]string{}
	retiredAt := map[string]uint64{}
	for _, cand := range versions {
		for id, used := range cand.KeyOf {
			if old, ok := retiredHere[id]; ok && old == used {
				return nil, fmt.Errorf("roster seq %d is signed by %q, which this chain retired at seq %d; a version above a retirement cannot be signed by the key it retired", cand.Seq, id, retiredAt[id])
			}
		}
		for id, kind := range cand.PinOf {
			switch kind {
			case "retired":
				return nil, fmt.Errorf("roster seq %d is signed by %q, which this node retired; the chain and the rotation record disagree, so it is refused rather than published", cand.Seq, id)
			case "next":
				cur, next := s.kr.pinSet(id)
				if len(next) != ed25519.PublicKeySize || len(cur) != ed25519.PublicKeySize {
					return nil, fmt.Errorf("roster seq %d is signed by the declared successor of %q, and this node cannot record that retirement (%s pins incomplete); refusing to publish a rotation that would not be written down", cand.Seq, id, id)
				}
				if s.rotationRecordedLocked(id, cur, next) {
					retiredHere[id], retiredAt[id] = keyText(cur), cand.Seq
					continue
				}
				if _, dup := rotated[id]; dup {
					continue
				}
				rotated[id] = cand.Seq
				retiredHere[id], retiredAt[id] = keyText(cur), cand.Seq
				out = append(out, RotationRecord{
					KeyID:     id,
					Retired:   keyText(cur),
					Successor: keyText(next),
					Seq:       cand.Seq,
					At:        ids.Now(),
				})
			}
		}
	}
	return out, nil
}

// writeRotationsLocked makes the retirement records durable before the roster
// that completes them is published (batch twenty-one, item 12): a publication
// whose retirement was lost would leave a key this node still accepts, because
// the record is what stops it. It returns the function that puts the file back
// if the publication does not take effect. Caller holds s.mu.
func (s *Store) writeRotationsLocked(recs []RotationRecord) (undo func(), err error) {
	noop := func() {}
	if len(recs) == 0 {
		return noop, nil
	}
	path := filepath.Join(s.dir, "rotation.json")
	prev, perr := os.ReadFile(path)
	f := rotationsFile{Rotations: append(append([]RotationRecord(nil), s.rotated...), recs...)}
	if _, err := writeJSON(path, f, 0o600); err != nil {
		return nil, fmt.Errorf("roster: the key retirement this roster completes could not be recorded in roster/rotation.json (%v); refusing to publish a roster whose retirement would be lost", err)
	}
	return func() {
		if perr == nil {
			_, _ = writeFile(path, prev, 0o600)
			return
		}
		_ = removeFile(path)
	}, nil
}

// applyRotationsLocked moves the written records into memory: the rotation is in
// force because the roster that completes it is current. Caller holds s.mu.
func (s *Store) applyRotationsLocked(recs []RotationRecord) {
	if len(recs) == 0 {
		return
	}
	s.rotated = append(s.rotated, recs...)
	for _, r := range recs {
		k, err := parseKeyText(r.Retired)
		if err != nil {
			continue // cannot happen: it came from a pin
		}
		if s.kr.Retired == nil {
			s.kr.Retired = map[string][]ed25519.PublicKey{}
		}
		s.kr.Retired[r.KeyID] = append(s.kr.Retired[r.KeyID], k)
	}
}

// AddRetiredPins returns kr with the keys this node retired under dataDir
// pinned as history-only. It is for readers that check a roster file offline
// (`a2a roster verify`) and must give the answer the installing node would:
// a retired key still verifies history and signs nothing that becomes current.
func AddRetiredPins(dataDir string, kr Keyring) (Keyring, error) {
	s := &Store{dir: filepath.Join(dataDir, "roster"), kr: kr}
	if err := s.loadRotations(); err != nil {
		return kr, err
	}
	return s.kr, nil
}

// Rotations returns the rotation records this node holds, oldest first.
func (s *Store) Rotations() []RotationRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]RotationRecord(nil), s.rotated...)
}

// OpenStore loads roster/current.json (if any) and the fork record.
func OpenStore(dataDir string, kr Keyring) (*Store, error) {
	s := &Store{dir: filepath.Join(dataDir, "roster"), kr: kr}
	for _, d := range []string{"history", "incoming"} {
		if err := os.MkdirAll(filepath.Join(s.dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	// The rotation records are read first: a key this node retired still
	// verifies the current roster and the history below it, and the record is
	// what makes that distinction (batch fourteen, item 4). The bootstrap
	// record and the baseline are read before the current roster, because both
	// are what a chain that begins mid-history or jumps is checked against.
	if err := s.loadRotations(); err != nil {
		return nil, err
	}
	if err := s.loadBootstrap(); err != nil {
		return nil, err
	}
	if err := s.loadBaseline(); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "current.json"))
	if err == nil {
		r, err := verifySignature(raw, kr)
		if err != nil {
			return nil, fmt.Errorf("roster/current.json: %w", err)
		}
		if err := s.checkInstalled(raw, r); err != nil {
			return nil, err
		}
		s.cur, s.raw = r, raw
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := s.loadFork(false); err != nil {
		return nil, err
	}
	return s, nil
}

// OpenStoreReadOnly loads the store without creating the history or incoming
// directories: it is for readers (`a2a doctor`, `a2a delegation show`) that
// must not change the node they inspect.
func OpenStoreReadOnly(dataDir string, kr Keyring) (*Store, error) {
	s := &Store{dir: filepath.Join(dataDir, "roster"), kr: kr}
	if err := s.loadRotations(); err != nil {
		return nil, err
	}
	if err := s.loadBootstrap(); err != nil {
		return nil, err
	}
	if err := s.loadBaseline(); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "current.json"))
	if err == nil {
		r, err := verifySignature(raw, kr)
		if err != nil {
			return nil, fmt.Errorf("roster/current.json: %w", err)
		}
		if err := s.checkInstalled(raw, r); err != nil {
			return nil, err
		}
		s.cur, s.raw = r, raw
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := s.loadFork(true); err != nil {
		return nil, err
	}
	return s, nil
}

// checkInstalled is the open-time rule that the signature is not the acceptance
// (batch twenty-one, item 4). A current.json is what this node stands on only if
// the version it names is the one this node stored at that sequence: the file
// alone proves somebody signed a document, not that this node ever accepted it.
// A file that verifies but has no history copy, or a copy that is a different
// document, is refused as an orphan of a chain this node does not hold.
func (s *Store) checkInstalled(raw []byte, r *Roster) error {
	h := mustHash(raw)
	hb, err := os.ReadFile(s.histPath(r.Seq))
	if err != nil {
		return fmt.Errorf("roster/current.json (seq %d, %s) is not a version this node installed: roster/history/%06d.json cannot be read (%v); "+
			"the file is refused as an orphan, because a signed file is not evidence that this node accepted it", r.Seq, shortHash(h), r.Seq, err)
	}
	hh, herr := Hash(hb)
	if herr != nil || hh != h {
		return fmt.Errorf("roster/current.json (seq %d, %s) is not the document stored at that sequence (%s): refused as an orphan, "+
			"because a signed file is not evidence that this node accepted it", r.Seq, shortHash(h), orNone(hh))
	}
	return nil
}

// loadFork reads roster/fork.json into the store. A missing file with a
// current roster is the normal state. A file that cannot be read, or that is
// not a fork record, is a refused start naming the file: a node that steps over
// a hard stop it cannot read has no hard stop (batch eleven, item 3).
//
// The marker is removed last when a fork is resolved, so a current roster that
// a resolution record names means the removal did not complete. A writable
// store removes the stale marker and carries on; a read-only reader (a2a
// doctor) takes it as resolved without touching anything, because it must not
// change the node it inspects.
func (s *Store) loadFork(readOnly bool) error {
	path := filepath.Join(s.dir, "fork.json")
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("roster/fork.json cannot be read: %w", err)
	}
	var f ForkInfo
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("roster/fork.json is not a fork record (%v): a node that cannot read the fork it recorded must not resume ordinary installs; resolve the fork, or remove the file by hand once it is resolved", err)
	}
	if f.Seq == 0 || len(f.Hashes) < 2 {
		return fmt.Errorf("roster/fork.json names seq %d and %d branch tip(s), and a fork record has two: a node that cannot read the fork it recorded must not resume ordinary installs", f.Seq, len(f.Hashes))
	}
	// The competing document the record carries must still authenticate: a
	// marker whose evidence is damaged is not a marker a node can act on, and
	// a reader that offers it as proof of the fork must know that (batch
	// twenty-one, item 7).
	if len(f.Competitor) > 0 {
		if _, err := f.Adjudicate(s.kr); err != nil {
			return fmt.Errorf("roster/fork.json: %v; a fork record whose competing document does not authenticate must not be stepped over", err)
		}
	}
	if s.cur != nil {
		// The marker is removed last when a fork is resolved. A current roster
		// that a resolution record names means the removal did not complete -
		// but only the resolution of THIS fork counts (batch twenty-one, item
		// 8): a record for some other fork that happens to name this roster
		// cannot clear this marker.
		ok, why := s.resolutionFor(&f, mustHash(s.raw))
		if why != "" {
			return fmt.Errorf("roster/fork.json: a resolution record names the current roster as ending a fork, and it is not the fork this node recorded: %s; the marker stands until the right resolution is recorded", why)
		}
		if ok {
			if readOnly {
				return nil
			}
			if err := removeFile(path); err != nil {
				return fmt.Errorf("the fork this node already resolved is still recorded in roster/fork.json, which cannot be removed: %w", err)
			}
			return nil
		}
	}
	s.fork = &f
	return nil
}

// resolutionFor reports whether the recorded resolutions contain the record
// that ends this fork with roster h, and why a record that names h does not
// bind to it. A resolution is bound to the exact fork it resolves (batch
// twenty-one, item 8): the same sequence, the same epoch, the same two tips,
// and the roster hash that ended it. Anything else is another fork's record and
// must not clear this marker.
func (s *Store) resolutionFor(f *ForkInfo, h string) (ok bool, why string) {
	tips := f.Set()
	for _, r := range s.Resolutions() {
		if r.ResolutionHash != h {
			continue
		}
		switch {
		case r.Seq != f.Seq:
			return false, fmt.Sprintf("the record is for the fork at seq %d, and this one is at seq %d", r.Seq, f.Seq)
		case r.Epoch != f.Epoch:
			return false, fmt.Sprintf("the record is for a fork at epoch %d, and this one is at epoch %d", r.Epoch, f.Epoch)
		case len(r.Tips) != len(tips):
			return false, fmt.Sprintf("the record names %d tip(s), and this fork has %d", len(r.Tips), len(tips))
		}
		for _, t := range r.Tips {
			if !tips[t] {
				return false, fmt.Sprintf("the record names %s as a tip, and this fork does not", t)
			}
		}
		return true, ""
	}
	return false, ""
}

// loadBaseline reads roster/baseline.json. A missing file is the normal state.
// A file that cannot be read or parsed refuses the open, like the fork record:
// a node that cannot read the account of its own jump must not silently walk a
// chain it has already declared unverifiable below a point. The newest entry
// whose version is really on disk explains the jump; an older entry, or one
// whose version is gone, is history and is ignored (the chain is then walked
// normally and any break it holds is reported honestly).
func (s *Store) loadBaseline() error {
	path := filepath.Join(s.dir, "baseline.json")
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("roster/baseline.json cannot be read: %w", err)
	}
	var f baselinesFile
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("roster/baseline.json is not a baseline record (%v): a node that cannot read the account of its re-baseline must not walk a chain it declared unverifiable", err)
	}
	for i := len(f.Baselines) - 1; i >= 0; i-- {
		bl := f.Baselines[i]
		if bl.Seq == 0 || bl.Hash == "" {
			continue
		}
		hb, err := os.ReadFile(s.histPath(bl.Seq))
		if err != nil {
			continue
		}
		if h, _ := Hash(hb); h != bl.Hash {
			continue
		}
		s.baseline = &bl
		return nil
	}
	return nil
}

// ActiveBaseline returns the re-baseline that is in force, or nil.
func (s *Store) ActiveBaseline() *Baseline {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.baseline == nil {
		return nil
	}
	b := *s.baseline
	return &b
}

// Current returns the accepted roster (nil if none) and its raw bytes.
func (s *Store) Current() (*Roster, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur, s.raw
}

// Seq returns the current seq (0 if none).
func (s *Store) Seq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return 0
	}
	return s.cur.Seq
}

// Fork returns the active fork record, if any.
func (s *Store) Fork() *ForkInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fork
}

func (s *Store) histPath(seq uint64) string {
	return filepath.Join(s.dir, "history", fmt.Sprintf("%06d.json", seq))
}

// Get returns version seq from history, only if the store can authenticate it:
// signed by the pinned coordinator and chained by prev hash to the current
// roster (see VerifiedHistory). A file in the history directory proves nothing
// by being there. For the current version it returns its history file, which
// must hold the same document as current.json.
func (s *Store) Get(seq uint64) ([]byte, error) {
	s.mu.Lock()
	cur, raw := s.cur, s.raw
	s.mu.Unlock()
	if cur == nil {
		return nil, errors.New("roster: no current roster")
	}
	if seq > cur.Seq {
		return nil, fmt.Errorf("roster seq %d is newer than the current roster (seq %d)", seq, cur.Seq)
	}
	if seq == cur.Seq {
		b, err := os.ReadFile(s.histPath(seq))
		if err != nil {
			return nil, err
		}
		if h, _ := Hash(b); h == "" || h != mustHash(raw) {
			return nil, fmt.Errorf("roster seq %d: the history file is not the current roster", seq)
		}
		return b, nil
	}
	versions, problems := s.walk(cur, raw, seq)
	for _, v := range versions {
		if v.Seq == seq {
			return v.Raw, nil
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("roster seq %d is not authenticated history: %s", seq, problems[0].Reason)
	}
	return nil, fmt.Errorf("roster seq %d is not in this store's history", seq)
}

// RenewalHistoryRaw returns the authenticated raw document at seq for the
// pure-renewal pin exception. An unresolved fork refuses the exception: while
// a fork stands, history below the branch this node installed cannot establish
// that the pinned roster belonged to the branch a policy was issued under.
// Callers must then fall back to the exact pin match.
func (s *Store) RenewalHistoryRaw(seq uint64) ([]byte, error) {
	if s == nil {
		return nil, errors.New("roster: no store")
	}
	s.mu.Lock()
	fork := s.fork
	s.mu.Unlock()
	if fork != nil {
		return nil, fmt.Errorf("roster: unresolved fork at seq %d refuses the pure-renewal history exception", fork.Seq)
	}
	raw, err := s.Get(seq)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	fork = s.fork
	s.mu.Unlock()
	if fork != nil {
		return nil, fmt.Errorf("roster: unresolved fork at seq %d refuses the pure-renewal history exception", fork.Seq)
	}
	return raw, nil
}

func mustHash(raw []byte) string {
	h, _ := Hash(raw)
	return h
}

// VerifiedVersion is one roster version the store authenticated.
type VerifiedVersion struct {
	Seq uint64
	Raw []byte
}

// HistoryProblem is a roster version, or a file in the history directory, that
// the store could not authenticate, with the reason in plain words.
type HistoryProblem struct {
	Seq    uint64 // 0 if the file name does not name a version
	File   string // the history file's name
	Reason string
	// Expected and Stored are the two identities a join compared, when the
	// break is a link that did not match: Expected is the parent hash the
	// version above names, Stored is the identity this store computed for the
	// version below. A canonical-form change and a different roster both look
	// like a mismatch, and printing both hashes is what lets an operator tell
	// them apart. Empty when the break is a missing or unsigned file.
	Expected string
	Stored   string
	// Explained marks a break the store can account for: a fork this node
	// recorded and then resolved with a roster that names both branch tips as
	// superseded, or a re-baseline that declares the old chain unverifiable
	// below a signed version. It is reported so the jump is visible, but it is
	// not a fault and must not fail an audit or a doctor run.
	Explained bool
}

// VerifiedHistory returns the roster versions the store can authenticate,
// newest first: the current roster, then each older version whose history
// file is signed by the pinned coordinator and whose hash is the prev of the
// version after it, walking back from current. The walk ends at the first
// version this store holds (one whose parent it never had, with nothing older
// on disk) or at the first problem. A problem - a version that is missing
// although older versions are on disk, unreadable, not signed by the
// coordinator, or not the parent the next version names - ends the walk:
// nothing below it is authenticated. Every such version, and every other file
// in the history directory that the walk did not authenticate, is returned as
// a problem saying why, so a broken chain is never silently cut short. The
// error is for a store with no current roster, or an unreadable directory.
func (s *Store) VerifiedHistory() ([]VerifiedVersion, []HistoryProblem, error) {
	s.mu.Lock()
	cur, raw := s.cur, s.raw
	s.mu.Unlock()
	if cur == nil {
		return nil, nil, errors.New("roster: no current roster")
	}
	versions, problems := s.walk(cur, raw, 0)
	entries, err := os.ReadDir(filepath.Join(s.dir, "history"))
	if err != nil {
		return nil, nil, err
	}
	onChain := map[uint64]bool{}
	for _, v := range versions {
		onChain[v.Seq] = true
	}
	reported := map[string]bool{}
	var breakAt uint64
	breakExplained := false
	for _, p := range problems {
		reported[p.File] = true
		breakAt = p.Seq
		breakExplained = p.Explained
	}
	for _, e := range entries {
		name := e.Name()
		if reported[name] || strings.HasPrefix(name, ".tmp-") {
			continue
		}
		var seq uint64
		if _, err := fmt.Sscanf(name, "%06d.json", &seq); err != nil || fmt.Sprintf("%06d.json", seq) != name {
			problems = append(problems, HistoryProblem{File: name,
				Reason: fmt.Sprintf("history file %s does not name a roster version; not used", name)})
			continue
		}
		if onChain[seq] {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(s.dir, "history", name)); err == nil {
			h, _ := Hash(b)
			if ok, why := s.explainedFork(seq, h, cur.Prev); ok {
				problems = append(problems, HistoryProblem{Seq: seq, File: name, Reason: why, Explained: true})
				continue
			}
		}
		if breakExplained && breakAt != 0 && seq < breakAt {
			problems = append(problems, HistoryProblem{Seq: seq, File: name, Explained: true,
				Reason: fmt.Sprintf("history file %s (seq %d) lies below the break in the chain at seq %d; not used", name, seq, breakAt)})
			continue
		}
		reason := fmt.Sprintf("history file %s (seq %d) is not on the chain to the current roster; not used", name, seq)
		switch {
		case seq > cur.Seq:
			reason = fmt.Sprintf("history file %s (seq %d) is newer than the current roster (seq %d) and was never installed; not used",
				name, seq, cur.Seq)
		case breakAt != 0 && seq < breakAt:
			reason = fmt.Sprintf("history file %s (seq %d) lies below the break in the chain at seq %d; not used",
				name, seq, breakAt)
		}
		problems = append(problems, HistoryProblem{Seq: seq, File: name, Reason: reason})
	}
	return versions, problems, nil
}

// walk authenticates versions from current back to (and including) stopAt,
// or to the start of the chain if stopAt is 0, and returns them newest first
// with the problem that ended the walk, if any.
func (s *Store) walk(cur *Roster, raw []byte, stopAt uint64) ([]VerifiedVersion, []HistoryProblem) {
	versions := []VerifiedVersion{{Seq: cur.Seq, Raw: raw}}
	// A re-baseline makes its own roster the oldest trusted version: nothing
	// below it is walked, because the identities the old chain was linked by
	// are exactly what stopped verifying. The break the record explains is
	// reported here, not re-derived from files that cannot link.
	if b := s.baseline; b != nil && b.Seq == cur.Seq && mustHash(raw) == b.Hash {
		return versions, []HistoryProblem{baselineProblem(b)}
	}
	expect, seq := cur.Prev, cur.Seq
	for seq > 1 && expect != "" && seq-1 >= stopAt {
		seq--
		name := filepath.Base(s.histPath(seq))
		b, err := os.ReadFile(s.histPath(seq))
		if errors.Is(err, os.ErrNotExist) {
			if s.historyBelow(seq) {
				return versions, []HistoryProblem{{Seq: seq, File: name, Expected: expect, Reason: fmt.Sprintf(
					"roster seq %d is missing from history although older versions are on disk; the chain to the current roster is broken there, and older versions are not used",
					seq)}}
			}
			return versions, nil // the first version this store ever held: nothing older to chain to
		}
		if err != nil {
			return versions, []HistoryProblem{{Seq: seq, File: name, Expected: expect, Reason: fmt.Sprintf(
				"roster seq %d cannot be read (%v); older versions are not used", seq, err)}}
		}
		r, err := verifySignature(b, s.kr)
		if err != nil {
			return versions, []HistoryProblem{{Seq: seq, File: name, Expected: expect, Reason: fmt.Sprintf(
				"roster seq %d is not signed by the pinned coordinator; it and older versions are not used", seq)}}
		}
		h, _ := Hash(b)
		if h != expect || r.Seq != seq {
			if ok, why := s.explainedFork(seq, h, expect); ok {
				return versions, []HistoryProblem{{Seq: seq, File: name, Expected: expect, Stored: h, Reason: why, Explained: true}}
			}
			return versions, []HistoryProblem{{Seq: seq, File: name, Expected: expect, Stored: h, Reason: fmt.Sprintf(
				"roster seq %d is not the parent that seq %d names: the parent it names is %s, and the identity of the stored version is %s; "+
					"(a roster signed by an older build has a different identity, so a mismatch here is either an in-place upgrade whose signed form changed - re-baseline - or a different roster), it and older versions are not used",
				seq, seq+1, expect, h)}}
		}
		versions = append(versions, VerifiedVersion{Seq: seq, Raw: b})
		if bl := s.baseline; bl != nil && bl.Seq == seq && h == bl.Hash {
			return versions, []HistoryProblem{baselineProblem(bl)}
		}
		expect = r.Prev
	}
	return versions, nil
}

// historyBelow reports whether any history file names a version below seq.
func (s *Store) historyBelow(seq uint64) bool {
	entries, err := os.ReadDir(filepath.Join(s.dir, "history"))
	if err != nil {
		return false
	}
	for _, e := range entries {
		var n uint64
		if _, err := fmt.Sscanf(e.Name(), "%06d.json", &n); err == nil && n < seq {
			return true
		}
	}
	return false
}

// maxInstallAttempts bounds how often Install starts over because the current
// roster changed while it was fetching missing versions.
const maxInstallAttempts = 3

// ErrBaseMoved is returned by Install when the current roster changed under it
// on every one of maxInstallAttempts attempts. Nothing was published; the
// caller may offer the candidate again.
var ErrBaseMoved = errors.New("roster base kept changing while fetching")

// installPlan is what Install learned about the store under the lock.
type installPlan struct {
	done bool // the result is final: ok and err say what it is
	ok   bool
	err  error

	base      *Roster           // current roster the plan was made against
	fork      *ForkInfo         // fork record the plan was made against
	resolving bool              // the candidate resolves fork: it jumps branches on purpose
	have      map[uint64][]byte // versions between base and candidate found in history
	missing   []uint64          // versions to fetch, highest first
}

// plan applies the acceptance rules that depend only on the store and works
// out which versions are missing. It does local file I/O only and never calls
// fetch.
func (s *Store) plan(cand *Roster, raw []byte, h string) installPlan {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := installPlan{base: s.cur, fork: s.fork, have: map[uint64][]byte{}}
	if s.cur == nil {
		if err := s.bootstrapProblemLocked(cand); err != nil {
			p.done, p.err = true, err
			return p
		}
	}
	if s.cur != nil && cand.Seq <= s.cur.Seq {
		p.done = true
		// One entry point, whichever road the document came by (batch
		// twenty-one, item 6): a version this node already holds is a no-op,
		// its own problem is refused as itself, and only a document that
		// authenticates, could legally sit there and differs from the stored
		// one is fork evidence (batch fourteen, item 1).
		_, p.err = s.assessLocked(cand, raw, h)
		return p
	}
	if s.fork != nil {
		if cand.Seq <= s.fork.Seq {
			p.done = true
			p.err = fmt.Errorf("%w: refusing seq %d until a seq above %d arrives", ErrFork, cand.Seq, s.fork.Seq)
			return p
		}
		if why := s.resolvesFork(cand, h); why != "" {
			p.done = true
			p.err = fmt.Errorf("%w: %s; %s", ErrFork, why, s.forkRefusal(cand.Seq).Error())
			return p
		}
		// The signer policy governs a resolution as it governs every roster,
		// through the same function, so the two rules cannot drift apart
		// (batch eleven, item 4). The epoch the node holds is the epoch the
		// fork was recorded at; resolvesFork has already checked the sentence
		// specific to a resolution.
		if err := checkTransition(s.cur, cand); err != nil {
			p.done = true
			p.err = fmt.Errorf("%w: a resolution is a roster and follows the epoch rule: %v", ErrFork, err)
			return p
		}
		// A resolving roster deliberately does not chain to the version this
		// node holds - that is what a fork means - so the chain checks below
		// do not apply to it. It has already been fully verified against the
		// pinned keys, which is what makes the jump safe.
		p.resolving = true
		return p
	}
	// The epoch and v1-transition rules tie a version to its parent. They are
	// applied here only when the candidate is the next version; a candidate
	// that skips versions is checked version by version in commit, once the
	// chain is in hand (a skip may legitimately climb one epoch in between).
	if s.cur == nil || cand.Seq == s.cur.Seq+1 {
		if err := checkTransition(s.cur, cand); err != nil {
			p.done = true
			p.err = err
			return p
		}
	}
	if s.cur == nil {
		return p
	}
	for seq := cand.Seq - 1; seq > s.cur.Seq; seq-- {
		if b, err := os.ReadFile(s.histPath(seq)); err == nil {
			p.have[seq] = b
		} else {
			p.missing = append(p.missing, seq)
		}
	}
	return p
}

// versionAtLocked returns the version this node holds at seq, authenticated:
// the current roster from memory for the current sequence, and the history file
// below it verified against the pinned keys. A file in history proves nothing by
// being there. Caller holds s.mu.
func (s *Store) versionAtLocked(seq uint64) (*Roster, []byte, error) {
	if s.cur != nil && seq == s.cur.Seq {
		return s.cur, s.raw, nil
	}
	b, err := os.ReadFile(s.histPath(seq))
	if err != nil {
		return nil, nil, fmt.Errorf("seq %d is not in this node's history", seq)
	}
	r, err := verifySignature(b, s.kr)
	if err != nil {
		return nil, nil, err
	}
	if r.Seq != seq {
		return nil, nil, fmt.Errorf("the file roster/history/%06d.json holds seq %d", seq, r.Seq)
	}
	return r, b, nil
}

// heldLocked returns the byte image of the version this node holds at seq: the
// current roster's bytes for the current sequence, the history file below it.
// The current sequence is answered from memory, because current.json is the
// document the node stands on and the history file is a copy of it: a
// comparison against the copy can disagree with the node's own state (batch
// twenty-one, item 6). Caller holds s.mu.
func (s *Store) heldLocked(seq uint64) ([]byte, bool) {
	if s.cur != nil && seq == s.cur.Seq {
		return s.raw, true
	}
	b, err := os.ReadFile(s.histPath(seq))
	if err != nil {
		return nil, false
	}
	return b, true
}

// legalityLocked says whether cand could legally be a version of this chain at
// the place its seq names, before its identity is compared with anything on
// disk. A candidate at or below the current seq is fork evidence only if it
// could legally sit there (batch fourteen, item 1).
//
// The base it is compared against is the base it names (batch twenty-one, item
// 5): the version this node holds at cand.Seq-1, authenticated, and the one
// whose identity is cand.Prev. Comparing a same-sequence candidate against the
// document this node happens to hold at that sequence applied one base's epoch
// rule to a candidate built on another, and reading the base below the head
// without verifying it let a planted history file make a document "legal".
// A candidate that names a base this node does not hold, or holds without it
// authenticating, is refused as itself and no fork is recorded for it. The
// caller has authenticated the candidate itself. Caller holds s.mu.
func (s *Store) legalityLocked(cand *Roster) error {
	if cand.RosterV < RosterV2 && s.cur != nil && s.cur.RosterV >= RosterV2 {
		// The sentence is the transition rule's own, so the same document is
		// refused in the same words however it arrived.
		return checkTransition(s.cur, cand)
	}
	if cand.Seq <= 1 {
		if s.cur != nil && s.cur.Seq == cand.Seq {
			return checkTransition(s.cur, cand)
		}
		return checkTransition(nil, cand)
	}
	base, braw, err := s.versionAtLocked(cand.Seq - 1)
	if err != nil {
		return fmt.Errorf("roster seq %d: the version it claims as its predecessor (seq %d) cannot be authenticated here (%v); refused, and no fork is recorded for it",
			cand.Seq, cand.Seq-1, err)
	}
	if bh := mustHash(braw); bh != cand.Prev {
		return fmt.Errorf("roster seq %d: it names %s as its predecessor, and the version this node holds at seq %d is %s; it is not a version of this chain, so it is refused and no fork is recorded for it",
			cand.Seq, orNone(cand.Prev), cand.Seq-1, bh)
	}
	return checkTransition(base, cand)
}

// assessLocked is the one entry point for "this document could be a fork"
// (batch twenty-one, item 6). Every path that can make a document current calls
// it, so the same document is judged the same way whichever road it arrived by,
// and none of them keeps a second copy of the rule. It reports noop=true when
// the document is a version this node already holds - an install that is a
// no-op stays a no-op - and an error otherwise: the fork refusal when the
// document is fork evidence, or the refusal naming its own problem. The caller
// has authenticated the document. Caller holds s.mu.
func (s *Store) assessLocked(cand *Roster, raw []byte, h string) (noop bool, err error) {
	if s.fork != nil {
		// A fork is already recorded and its record is the operator's map of
		// what to reconcile. A further branch at or below the recorded seq
		// must not overwrite the two tips with itself: the first disagreement
		// recorded is the one an operator can act on.
		return false, s.forkRefusal(cand.Seq)
	}
	if held, known := s.heldLocked(cand.Seq); known && mustHash(held) == h {
		return true, nil
	}
	if err := s.legalityLocked(cand); err != nil {
		return false, err
	}
	if _, known := s.heldLocked(cand.Seq); known {
		return false, s.forkOnSameSeqLocked(cand, raw, h)
	}
	return false, fmt.Errorf("roster seq %d is not newer than current %d", cand.Seq, s.cur.Seq)
}

// forkOnSameSeqLocked is the fork half of that comparison, and the only place a
// fork is raised by a version at or below the current seq. The record is made
// against the version this node holds, not against the seq the divergent
// document carries: when the other branch is behind, the two versions are not
// at the same seq, and a record whose seq was the lower one could never be
// resolved by a roster above the version this node actually stands on. The
// competing document's position and signed bytes go into the record, so a later
// reader can adjudicate the fork without the original file (batch twenty-one,
// item 7). Caller holds s.mu.
func (s *Store) forkOnSameSeqLocked(cand *Roster, raw []byte, h string) error {
	if s.fork != nil {
		return s.forkRefusal(cand.Seq)
	}
	heldH := mustHash(s.raw)
	if err := s.recordForkLocked(&ForkInfo{
		Seq:            s.cur.Seq,
		Hashes:         []string{heldH, h},
		Epoch:          s.cur.Epoch,
		Since:          ids.Now(),
		CompetitorSeq:  cand.Seq,
		CompetitorHash: h,
		Competitor:     append([]byte(nil), raw...),
	}); err != nil {
		return err
	}
	return s.forkRefusal(cand.Seq)
}

// recordForkLocked makes f the fork this node stands on: in memory first, then
// on disk. A node that cannot write the record keeps it in memory and returns
// the refusal: installing the candidate would be installing after seeing a fork
// it cannot report, which is the state the hard stop exists to prevent (batch
// eleven, item 3). Caller holds s.mu.
func (s *Store) recordForkLocked(f *ForkInfo) error {
	s.fork = f
	path := filepath.Join(s.dir, "fork.json")
	if _, err := writeJSON(path, f, 0o600); err != nil {
		return fmt.Errorf("%w: the fork between %s and %s could not be recorded in %s (%v): refusing to install until it can be, "+
			"because a node that cannot record what it saw must not install as if it saw nothing",
			ErrFork, f.Hashes[0], f.Hashes[len(f.Hashes)-1], path, err)
	}
	return nil
}

// forkRefusal is the one sentence every refusal names: which two tips are in
// conflict, at which epoch, and what a resolving roster must carry. Caller
// holds s.mu or has a stable fork pointer.
func (s *Store) forkRefusal(seq uint64) error {
	f := s.fork
	return fmt.Errorf("%w: refusing seq %d while the fork between %s and %s (epoch %d) stands: only a roster that "+
		"carries that epoch and names both tips in supersedes resolves it",
		ErrFork, seq, f.Hashes[0], f.Hashes[len(f.Hashes)-1], f.Epoch)
}

// resolvesFork says whether cand is the roster that ends the recorded fork; it
// returns the reason when it is not, in the operator's words. A resolving
// roster must carry the same epoch the fork was recorded at, name exactly both
// tip hashes as superseded, and continue one of the two branches (its prev is
// one of the tips, or the version this node holds now). Caller holds s.mu.
func (s *Store) resolvesFork(cand *Roster, h string) string {
	f := s.fork
	if f == nil {
		return ""
	}
	if cand.RosterV < RosterV2 {
		return "a v1 roster carries neither epoch nor supersedes and cannot resolve a fork"
	}
	// The signer policy applies to a resolution exactly as it applies to any
	// other roster (batch eleven, item 4): the routine pair resolves at the
	// epoch the fork was recorded at, and a roster the offline recovery key
	// signed raises it by one. checkTransition is the same decision
	// (checkTransition(base, cand) below); this check only keeps the sentence
	// specific to a resolution.
	wantEpoch := f.Epoch
	if signerIDs(cand)[KeyRecovery] {
		wantEpoch = f.Epoch + 1
	}
	if cand.Epoch != wantEpoch {
		if wantEpoch != f.Epoch {
			return fmt.Sprintf("the offline recovery key signed it, so it carries epoch %d, and it carries epoch %d: the fork was recorded at epoch %d, and a roster the recovery key signed raises the epoch by exactly one",
				wantEpoch, cand.Epoch, f.Epoch)
		}
		return fmt.Sprintf("it carries epoch %d, and the fork was recorded at epoch %d", cand.Epoch, f.Epoch)
	}
	have := map[string]bool{}
	for _, t := range cand.Supersedes {
		have[t] = true
	}
	want := f.Set()
	if len(have) != len(want) {
		return fmt.Sprintf("supersedes names %d tip(s), and the fork has %d", len(have), len(want))
	}
	for t := range want {
		if !have[t] {
			return fmt.Sprintf("supersedes does not name %s as superseded", t)
		}
	}
	// The chain must reach one ancestor: the resolution is built on one of the
	// two tips, and it is the immediate successor of what it builds on.
	baseSeq := f.Seq
	if s.cur != nil && cand.Prev == mustHash(s.raw) {
		baseSeq = s.cur.Seq
	} else if !want[cand.Prev] {
		return fmt.Sprintf("its prev %q continues neither recorded branch tip", cand.Prev)
	}
	if cand.Seq != baseSeq+1 {
		return fmt.Sprintf("it is seq %d, and a resolution follows the tip it continues (seq %d)", cand.Seq, baseSeq)
	}
	return ""
}

// publishResolutionLocked records the fork resolution and publishes the
// resolving roster. The tip this node held is archived rather than removed, so
// an auditor can still see both sides of what was reconciled.
//
// The order is the contract (batch eleven, item 3). The resolution record is
// written before current.json, so a record naming a roster that never became
// current is simply not used (its history hash does not match) and a current
// roster is never a jump nothing explains. The marker is removed last: while it
// stands the node still refuses, and a removal that fails is reported as an
// install in effect but not settled. The next open finishes the removal, since
// the current roster is the one the resolution record names (loadFork).
func (s *Store) publishResolutionLocked(cand *Roster, raw []byte) error {
	marker := filepath.Join(s.dir, "fork.json")
	if s.cur != nil && len(s.raw) > 0 {
		dir := filepath.Join(s.dir, "superseded")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		h := mustHash(s.raw)
		name := fmt.Sprintf("%06d-%s.json", s.cur.Seq, strings.TrimPrefix(h, "sha256:"))
		if _, err := writeFile(filepath.Join(dir, name), s.raw, 0o644); err != nil {
			return err
		}
	}
	if _, err := writeFile(s.histPath(cand.Seq), raw, 0o644); err != nil {
		return err
	}
	h := mustHash(raw)
	var f resolutionsFile
	_ = fsutil.ReadJSON(filepath.Join(s.dir, "fork-resolved.json"), &f)
	recorded := false
	for _, r := range f.Resolutions {
		if r.Resolution == cand.Seq && r.ResolutionHash == h {
			recorded = true
		}
	}
	if !recorded {
		f.Resolutions = append(f.Resolutions, Resolution{
			Seq: s.fork.Seq, Tips: append([]string(nil), s.fork.Hashes...), Epoch: s.fork.Epoch,
			At: ids.Now(), Resolution: cand.Seq, ResolutionHash: h,
		})
		if _, err := writeJSON(filepath.Join(s.dir, "fork-resolved.json"), f, 0o600); err != nil {
			return err
		}
	}
	// The retirement a resolving roster completes is durable before the roster
	// itself, like any other publication (batch twenty-one, item 12).
	recs, err := s.rotationRecordsLocked([]*Roster{cand})
	if err != nil {
		return err
	}
	undoRot, err := s.writeRotationsLocked(recs)
	if err != nil {
		return err
	}
	current := filepath.Join(s.dir, "current.json")
	if _, err := writeFile(current, raw, 0o644); err != nil {
		// The write failed, but its rename may have landed. What is on disk
		// decides, as it does for an ordinary publish.
		if onDisk, rerr := os.ReadFile(current); rerr != nil || !bytes.Equal(onDisk, raw) {
			undoRot()
			return err
		}
		s.adoptLocked(cand, raw)
		s.applyRotationsLocked(recs)
		cpErr := s.advanceRecoveryLocked()
		if rerr := s.clearForkMarkerLocked(marker); rerr != nil {
			return errors.Join(fmt.Errorf("%w: %w", ErrNotDurable, rerr), cpErr)
		}
		if cpErr != nil {
			return cpErr
		}
		return fmt.Errorf("%w: %w", ErrNotDurable, err)
	}
	s.adoptLocked(cand, raw)
	s.applyRotationsLocked(recs)
	cpErr := s.advanceRecoveryLocked()
	if err := s.clearForkMarkerLocked(marker); err != nil {
		if cpErr != nil {
			return errors.Join(fmt.Errorf("%w: %w", ErrNotDurable, err), cpErr)
		}
		return fmt.Errorf("%w: %w", ErrNotDurable, err)
	}
	if cpErr != nil {
		return cpErr
	}
	return nil
}

// clearForkMarkerLocked removes the fork record and forgets the fork. The
// marker's removal is the last step of a resolution, so a failure here leaves
// the resolution in effect and the record behind for the next open to finish.
// Caller holds s.mu.
func (s *Store) clearForkMarkerLocked(marker string) error {
	if err := removeFile(marker); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("the fork this roster resolved is still recorded in %s (%v); the next open removes it", marker, err)
	}
	s.fork = nil
	return nil
}

// explainedFork reports whether a history break at seq, holding hash, is the
// recorded resolution of a fork rather than damage: the current roster's prev
// is one tip, the history file at seq is the other, and a resolution record
// names both and the roster that ended it.
func (s *Store) explainedFork(seq uint64, hash, expect string) (bool, string) {
	for _, r := range s.Resolutions() {
		if r.Seq != seq || r.Resolution != seq+1 || len(r.Tips) != 2 ||
			!containsStr(r.Tips, hash) || !containsStr(r.Tips, expect) {
			continue
		}
		// The version recorded as the resolution must still be the one in
		// history: a stale record cannot explain a later, different break.
		b, err := os.ReadFile(s.histPath(r.Resolution))
		if err != nil || mustHash(b) != r.ResolutionHash {
			continue
		}
		// And it must be the resolution of THIS break (batch twenty-one, item
		// 8): the roster must carry the epoch the record names, name both tips
		// as superseded, and continue the tip the break sits on. A record whose
		// roster says something else explains nothing.
		rr, err := Parse(b)
		if err != nil || rr.Epoch != r.Epoch || rr.Prev != expect {
			continue
		}
		named := map[string]bool{}
		for _, t := range rr.Supersedes {
			named[t] = true
		}
		if len(named) != len(r.Tips) {
			continue
		}
		missing := false
		for _, t := range r.Tips {
			if !named[t] {
				missing = true
			}
		}
		if missing {
			continue
		}
		return true, fmt.Sprintf("resolved fork: seq %d holds branch tip %s; the roster at seq %d supersedes both %s and %s",
			seq, shortHash(hash), r.Resolution, shortHash(r.Tips[0]), shortHash(r.Tips[1]))
	}
	return false, ""
}

// top2Seq names the highest seq in a carried run, for the fork refusal.
func top2Seq(versions [][]byte) uint64 {
	var top uint64
	for _, b := range versions {
		if r, err := Parse(b); err == nil && r.Seq > top {
			top = r.Seq
		}
	}
	return top
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func shortHash(h string) string {
	h = strings.TrimPrefix(h, "sha256:")
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// baselineProblem is the one explained history problem a re-baseline reports:
// the chain is trusted from the baseline roster forward, and the record says
// where and why the old chain stopped being verifiable. It is Explained, so it
// never fails an audit or a doctor run, but it is always printed, so the jump
// is visible rather than hidden.
func baselineProblem(b *Baseline) HistoryProblem {
	return HistoryProblem{
		Seq:       b.Seq,
		File:      fmt.Sprintf("%06d.json", b.Seq),
		Explained: true,
		Reason: fmt.Sprintf("history is re-baselined at seq %d; the chain is trusted from there forward. The old chain below it stopped verifying at seq %d, "+
			"where the parent it named was %s and the identity of the stored version was %s (reason: %s)",
			b.Seq, b.FailedSeq, orNone(b.ExpectedParent), orNone(b.StoredHash), b.Why),
	}
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// commit verifies the whole chain from the current roster to the candidate and
// publishes it, all under the lock and with local file I/O only. It reports
// moved=true, having changed nothing, if the store is no longer in the state
// the plan was made against. History files are written before current.json
// and the in-memory pointer, so a reader sees the old current or the new one;
// if any write fails, the files this call created are removed again.
func (s *Store) commit(cand *Roster, raw []byte, p installPlan, fetched map[uint64][]byte) (moved bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != p.base || s.fork != p.fork {
		return true, nil
	}
	// The rotation decision was made when the document was verified, before any
	// fetch; the window it measures may have run out since. It is re-evaluated
	// here, under the lock that publishes (batch twenty-one, item 10), so a
	// document cannot be published on a decision that is no longer true.
	if err := candidateSignerProblem(cand, s.kr); err != nil {
		return false, err
	}
	if err := s.verifyRecoveryBeforeWriteLocked(); err != nil {
		return false, err
	}
	if p.resolving {
		if err := s.publishResolutionLocked(cand, raw); err != nil {
			return false, err
		}
		return false, nil
	}
	chain := [][]byte{raw}
	if s.cur != nil {
		for seq := cand.Seq - 1; seq > s.cur.Seq; seq-- {
			b, ok := p.have[seq]
			if !ok {
				b = fetched[seq]
			}
			chain = append([][]byte{b}, chain...)
		}
		chain = append([][]byte{s.raw}, chain...)
		for i := 1; i < len(chain); i++ {
			r, err := verifySignature(chain[i], s.kr)
			if err != nil {
				return false, err
			}
			ph, _ := Hash(chain[i-1])
			prev, _ := Parse(chain[i-1])
			if r.Seq != prev.Seq+1 || r.Prev != ph {
				return false, fmt.Errorf("roster prev chain broken at seq %d", r.Seq)
			}
			if err := checkTransition(prev, r); err != nil {
				return false, err
			}
		}
		chain = chain[1:]
	}
	if err := s.publishLocked(chain, cand, raw); err != nil {
		return false, err
	}
	return false, nil
}

// publishLocked writes the versions in chain to history, then current.json,
// then moves the in-memory current to cand (whose bytes are raw, the last
// element of chain). History files go first, so a reader sees the old current
// or the new one and a crash never leaves current.json pointing at a missing
// ancestor; if a write fails before current.json is replaced, the files this
// call created are removed again. If current.json was replaced but the write
// still reported an error, the publish is in effect: memory follows the disk
// and the error carries ErrNotDurable. Caller holds s.mu and has verified the
// chain.
func (s *Store) publishLocked(chain [][]byte, cand *Roster, raw []byte) error {
	// The retirement this run completes is durable before the roster it belongs
	// to, and every version in the run is accounted for, not only the last
	// (batch twenty-one, items 11 and 12).
	versions := make([]*Roster, 0, len(chain))
	for _, b := range chain {
		// Verified again rather than merely parsed: the rotation accounting
		// reads which pin each signature verified under (PinOf), and a parsed
		// document has not been classified.
		r, err := verifySignature(b, s.kr)
		if err != nil {
			return err
		}
		versions = append(versions, r)
	}
	recs, err := s.rotationRecordsLocked(versions)
	if err != nil {
		return err
	}
	undoRot, err := s.writeRotationsLocked(recs)
	if err != nil {
		return err
	}
	var created []string
	undo := func() {
		for _, path := range created {
			removeFile(path)
		}
		undoRot()
	}
	for _, b := range chain {
		r, _ := Parse(b)
		path := s.histPath(r.Seq)
		// A file that is not there yet is ours to remove, and is listed before
		// it is written: a write that reports an error may still have put it
		// in place (its rename landed, its directory sync failed). A file that
		// was already there is never removed.
		if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
			created = append(created, path)
		}
		if _, err := writeFile(path, b, 0o644); err != nil {
			undo()
			return err
		}
	}
	// A node's first install is where it starts: the record names the sequence
	// and the identity, so a chain that begins mid-history has a root its own
	// open can check (batch twenty-one, item 3).
	var boot *BootstrapRoot
	if s.cur == nil && s.bootstrap == nil {
		boot = &BootstrapRoot{Seq: cand.Seq, Hash: mustHash(raw), At: ids.Now()}
		bpath := filepath.Join(s.dir, "bootstrap.json")
		if _, statErr := os.Stat(bpath); os.IsNotExist(statErr) {
			created = append(created, bpath)
		}
		if _, err := writeJSON(bpath, boot, 0o600); err != nil {
			undo()
			return fmt.Errorf("roster: this node's first roster could not be recorded in roster/bootstrap.json (%v); refusing to publish a roster whose start is not written down", err)
		}
	}
	current := filepath.Join(s.dir, "current.json")
	if _, err := writeFile(current, raw, 0o644); err != nil {
		// The write failed, but its rename may have landed. What is on disk
		// decides: a restart loads current.json, so memory must agree with it.
		if onDisk, rerr := os.ReadFile(current); rerr != nil || !bytes.Equal(onDisk, raw) {
			undo() // the old current.json is still there: nothing took effect
			return err
		}
		// The new version is in effect. Its history stays, memory moves to it,
		// and the caller is told it is not proven durable.
		s.adoptLocked(cand, raw)
		if boot != nil {
			s.bootstrap, s.bootstrapSeq = boot, boot.Seq
		}
		s.applyRotationsLocked(recs)
		if cpErr := s.advanceRecoveryLocked(); cpErr != nil {
			return errors.Join(fmt.Errorf("%w: %w", ErrNotDurable, err), cpErr)
		}
		return fmt.Errorf("%w: %w", ErrNotDurable, err)
	}
	s.adoptLocked(cand, raw)
	if boot != nil {
		s.bootstrap, s.bootstrapSeq = boot, boot.Seq
	}
	s.applyRotationsLocked(recs)
	return s.advanceRecoveryLocked()
}

// adoptLocked makes cand (whose bytes are raw) the current roster in memory.
// The fork record is cleared by the caller, which is the only place that knows
// whether the removal is part of what it is publishing (publishResolutionLocked
// removes it last, and reports a removal it could not make). Caller holds s.mu.
func (s *Store) adoptLocked(cand *Roster, raw []byte) {
	s.cur, s.raw = cand, raw
}

// InstallSegment installs a run of consecutive roster versions carried by a
// peer, all or nothing. Carriage is data, not authority: the run must start at
// the version after current, every version must verify against the pinned keys,
// and each must link to the hash of the one before it. If anything fails,
// nothing is written and the error says why.
//
// Carriage is held to the same rules as a roster offered as a file (batch
// eleven, item 5). The version that becomes current runs checkDocument - the
// endpoint, limits and agent rules Install applies through Verify - and a
// carried version at or below the current seq is compared with the version this
// node holds through sameAsHeldLocked/forkOnSameSeqLocked, the same comparison
// Install makes, so a competing roster raises a fork record however it arrives.
// A recorded fork still blocks a segment that does not rise above it, and a
// carried resolution follows the epoch rule like any other roster. It never
// calls out of the store, so it is safe to run under the caller's own locks. It
// returns how many versions became part of history (the last one is current).
func (s *Store) InstallSegment(versions [][]byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return 0, errors.New("roster segment: no base roster")
	}
	if err := s.verifyRecoveryBeforeWriteLocked(); err != nil {
		return 0, err
	}
	var fresh [][]byte
	for _, b := range versions {
		r, err := Parse(b)
		if err != nil {
			return 0, fmt.Errorf("roster segment: unreadable version: %w", err)
		}
		if r.Seq > s.cur.Seq {
			fresh = append(fresh, b)
			continue
		}
		// Not installed, but still compared: a carried copy of a version this
		// node holds is nothing to do, and a carried copy that differs from
		// the version it holds is the fork evidence a direct install records.
		// Carriage is data, not authority, so the same order as Install
		// applies (batch fourteen, item 1): a copy of what this node holds is
		// a no-op; otherwise authenticate, check that the document could
		// legally sit at that seq, and only then compare hashes. Comparing
		// first would let any peer stop the node with a well-formed file it
		// cannot sign.
		h, err := Hash(b)
		if err != nil {
			return 0, fmt.Errorf("roster segment: %w", err)
		}
		if held, known := s.heldLocked(r.Seq); known && mustHash(held) == h {
			continue
		}
		if _, err := verifySignature(b, s.kr); err != nil {
			return 0, fmt.Errorf("roster segment: a carried version at or below seq %d does not authenticate: %w", s.cur.Seq, err)
		}
		noop, err := s.assessLocked(r, b, h)
		if err != nil {
			return 0, fmt.Errorf("roster segment: %w", err)
		}
		if noop {
			continue
		}
	}
	if len(fresh) == 0 {
		return 0, nil
	}
	if s.fork != nil {
		// A standing fork is ended only by the resolving roster itself; a
		// carried run of ordinary versions would silently continue whichever
		// branch it happens to chain to.
		if len(fresh) == 1 {
			r, err := Verify(fresh[0], s.kr)
			if err != nil {
				return 0, fmt.Errorf("roster segment: %w", err)
			}
			if why := s.resolvesFork(r, mustHash(fresh[0])); why == "" {
				if err := checkTransition(s.cur, r); err != nil {
					return 0, fmt.Errorf("roster segment: %w: a resolution is a roster and follows the epoch rule: %v", ErrFork, err)
				}
				if err := s.publishResolutionLocked(r, fresh[0]); err != nil {
					if errors.Is(err, ErrNotDurable) {
						return 1, err
					}
					return 0, err
				}
				return 1, nil
			} else {
				return 0, fmt.Errorf("roster segment: %w: %s", s.forkRefusal(r.Seq), why)
			}
		}
		return 0, s.forkRefusal(top2Seq(fresh))
	}
	chain := append([][]byte{s.raw}, fresh...)
	var top *Roster
	for i := 1; i < len(chain); i++ {
		r, err := verifySignature(chain[i], s.kr)
		if err != nil {
			return 0, fmt.Errorf("roster segment: %w", err)
		}
		prev, _ := Parse(chain[i-1])
		ph, _ := Hash(chain[i-1])
		if r.Seq != prev.Seq+1 || r.Prev != ph {
			return 0, fmt.Errorf("roster segment: prev chain broken at seq %d", r.Seq)
		}
		if err := checkTransition(prev, r); err != nil {
			return 0, fmt.Errorf("roster segment: %w", err)
		}
		top = r
	}
	// The document checks are the ones Install applies to a candidate: only the
	// version that becomes current is held to them, and it is held to all of
	// them. The ones below it are history.
	if err := candidateSignerProblem(top, s.kr); err != nil {
		return 0, fmt.Errorf("roster segment: %w", err)
	}
	if err := checkDocument(top); err != nil {
		return 0, fmt.Errorf("roster segment: %w", err)
	}
	if err := s.publishLocked(fresh, top, fresh[len(fresh)-1]); err != nil {
		if errors.Is(err, ErrNotDurable) {
			return len(fresh), err // in history and current, not proven durable
		}
		return 0, err
	}
	return len(fresh), nil
}

// Install applies the acceptance rules of SPEC 2 to a candidate. fetch, if
// not nil, returns missing intermediate versions from the peer that offered it.
// It returns (true, nil) when the candidate became current.
//
// fetch is never called with the store lock held: it may do network I/O and
// may itself read the store (the daemon's does, to find the peer's address).
// Install works in three steps. It plans under the lock, fetches what is
// missing without it, then takes the lock again and publishes only if the
// store is still in the state it planned against. If it is not (another
// Install published meanwhile), it starts over from the new current roster, up
// to maxInstallAttempts times, and then returns ErrBaseMoved. A failed attempt
// publishes and keeps nothing. Every version in the chain is verified against
// the pinned coordinator key and its parent's hash before anything is written.
func (s *Store) Install(raw []byte, fetch func(seq uint64) ([]byte, error)) (bool, error) {
	cand, err := Verify(raw, s.kr)
	if err != nil {
		return false, err
	}
	h, err := Hash(raw)
	if err != nil {
		return false, err
	}
	var lastBase uint64
	for attempt := 1; attempt <= maxInstallAttempts; attempt++ {
		p := s.plan(cand, raw, h)
		if p.done {
			if p.ok && p.err == nil {
				if err := s.syncRecovery(); err != nil {
					return false, err
				}
			}
			return p.ok, p.err
		}
		if p.base != nil {
			lastBase = p.base.Seq
		}
		fetched := map[uint64][]byte{}
		for _, seq := range p.missing {
			if fetch == nil {
				return false, fmt.Errorf("roster chain gap: seq %d missing", seq)
			}
			b, err := fetch(seq)
			if err != nil {
				return false, fmt.Errorf("roster chain gap: fetch seq %d: %w", seq, err)
			}
			fetched[seq] = b
		}
		moved, err := s.commit(cand, raw, p, fetched)
		if errors.Is(err, ErrNotDurable) {
			return true, err // in effect, not proven durable
		}
		if err != nil {
			return false, err
		}
		if !moved {
			return true, nil
		}
	}
	return false, fmt.Errorf("%w: seq %d could not be installed in %d attempts; the current roster changed each time (last base seq %d)",
		ErrBaseMoved, cand.Seq, maxInstallAttempts, lastBase)
}

// Rebaseline signs a fresh roster on top of the current one and records it as
// the baseline: the chain is trusted from that roster forward, and nothing
// below it is walked. It exists for an in-place upgrade whose signed form (and
// so every roster's identity) changed between builds, which leaves the old
// history unlinkable through no fault of the operator. It is a confession, not
// a convenience:
//
//   - it is refused when the chain verifies, because then there is nothing to
//     confess;
//   - it is refused while a fork is recorded and unresolved, because a baseline
//     is not a way past a fork;
//   - the baseline roster is signed under the normal rules (two keys, the
//     epoch rule), so rebaseline is never a way to sign with one key.
//
// The record names the sequence at which verification first failed, the two
// identities that disagreed, the operator's mandatory reason, the signer key
// ids and the time. The roster is installed first, so the record always
// explains a version that is really on the chain; if the record write then
// fails, doctor keeps failing loudly and rebaseline can be run again.
func (s *Store) Rebaseline(signers []Signer, why string) (Baseline, error) {
	if err := checkSignerSet(signers); err != nil {
		return Baseline{}, err
	}
	if strings.TrimSpace(why) == "" {
		return Baseline{}, errors.New("a re-baseline records why the old chain stopped verifying: --why must not be empty")
	}
	s.mu.Lock()
	cur, raw, fork := s.cur, s.raw, s.fork
	var problems []HistoryProblem
	if cur != nil {
		_, problems = s.walk(cur, raw, 0)
	}
	s.mu.Unlock()
	if cur == nil {
		return Baseline{}, errors.New("roster: no current roster to re-baseline")
	}
	if fork != nil {
		return Baseline{}, fmt.Errorf("%w: a fork between %s and %s (epoch %d) is recorded and unresolved; resolve it before re-baselining, because a baseline is not a way past a fork",
			ErrFork, fork.Hashes[0], fork.Hashes[len(fork.Hashes)-1], fork.Epoch)
	}
	var brk *HistoryProblem
	for i := range problems {
		if !problems[i].Explained {
			brk = &problems[i]
			break
		}
	}
	if brk == nil {
		return Baseline{}, errors.New("the roster chain verifies; a re-baseline is a confession, not a convenience, and there is nothing here to re-baseline")
	}
	// The baseline roster is a normal roster carrying the same membership: the
	// next version of the chain, signed by the same rules as any other. It does
	// not carry supersedes (this is not a fork resolution), it does not change
	// the roster format, and it does not carry the failover note: the note
	// records one signing event, and this one is a re-baseline. The CLI's
	// `roster sign` clears it for the same reason, and a note kept here would
	// outlive the failover it describes.
	nr := &Roster{Nodes: append([]Node(nil), cur.Nodes...), Limits: cur.Limits}
	nr.Epoch = NextEpoch(cur, signers)
	nr.Recovery = HasRecovery(signers)
	raw2, err := Sign(nr, signers, raw, nil)
	if err != nil {
		return Baseline{}, err
	}
	h2, err := Hash(raw2)
	if err != nil {
		return Baseline{}, err
	}
	sids := make([]string, 0, len(signers))
	for _, sg := range signers {
		sids = append(sids, sg.KeyID)
	}
	sort.Strings(sids)
	bl := Baseline{
		Seq:            nr.Seq,
		Hash:           h2,
		FailedSeq:      brk.Seq,
		ExpectedParent: brk.Expected,
		StoredHash:     brk.Stored,
		Why:            why,
		Signers:        sids,
		At:             ids.Now(),
	}
	// Install the baseline roster first. If it does not become current, nothing
	// is recorded and the error says why. The baseline is authoritative only
	// once the version it names is read back from the store with the identity
	// it was signed with (batch twenty-one, item 9); a durability doubt is
	// returned when everything else holds.
	ok, ierr := s.Install(raw2, nil)
	if ierr != nil && !errors.Is(ierr, ErrNotDurable) {
		return Baseline{}, ierr
	}
	if !ok {
		return Baseline{}, fmt.Errorf("roster: the baseline roster at seq %d did not become current, so the baseline is not recorded", bl.Seq)
	}
	back, rerr := os.ReadFile(s.histPath(bl.Seq))
	if rerr != nil {
		return Baseline{}, fmt.Errorf("roster: the baseline roster was installed but roster/history/%06d.json cannot be read back (%v); the baseline is not recorded", bl.Seq, rerr)
	}
	readback := mustHash(back)
	cur, curRaw := s.Current()
	if cur == nil || cur.Seq != bl.Seq || mustHash(curRaw) != h2 || readback != h2 {
		got := "no current roster"
		if cur != nil {
			got = fmt.Sprintf("current seq %d with identity %s", cur.Seq, shortHash(mustHash(curRaw)))
		}
		return Baseline{}, fmt.Errorf("roster: the baseline roster was installed but reading it back gave %s (%s); the baseline is not recorded, because a record must name the version that is really on the node", shortHash(readback), got)
	}
	bl.InstalledHash, bl.ReadbackHash = h2, readback
	if werr := s.appendBaseline(bl); werr != nil {
		return Baseline{}, fmt.Errorf("the baseline roster is installed (seq %d) but the baseline record could not be written: %w; run rebaseline again to record it", bl.Seq, werr)
	}
	s.mu.Lock()
	s.baseline = &bl
	s.mu.Unlock()
	if ierr != nil {
		return bl, ierr // installed, not proven durable
	}
	return bl, nil
}

// appendBaseline adds bl to roster/baseline.json (keeping every earlier entry
// as history) and appends one event to log/audit.log. The JSON record is the
// authoritative account of the jump; the audit line mirrors it into the node's
// event log and is best effort.
func (s *Store) appendBaseline(bl Baseline) error {
	path := filepath.Join(s.dir, "baseline.json")
	f := baselinesFile{}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &f); err != nil {
			return fmt.Errorf("roster/baseline.json exists but cannot be read (%v); refusing to overwrite the only account of an earlier jump", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	f.Baselines = append(f.Baselines, bl)
	if _, err := writeJSON(path, f, 0o600); err != nil {
		return err
	}
	_ = s.auditRebaseline(bl)
	return nil
}

// auditRebaseline appends one roster_rebaseline line to log/audit.log. Best
// effort: the baseline record it mirrors is written atomically and is what
// doctor reads, so a busy or read-only log directory does not undo the jump.
func (s *Store) auditRebaseline(bl Baseline) error {
	dir := filepath.Join(filepath.Dir(s.dir), "log")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ev := map[string]any{
		"ts": ids.Now(), "event": "roster_rebaseline", "seq": bl.Seq, "failed_seq": bl.FailedSeq,
		"expected_parent": bl.ExpectedParent, "stored_hash": bl.StoredHash, "why": bl.Why, "signers": bl.Signers,
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := fsutil.SyncFile(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Resolutions returns the fork resolutions this store has recorded, oldest
// first.
func (s *Store) Resolutions() []Resolution {
	var f resolutionsFile
	if fsutil.ReadJSON(filepath.Join(s.dir, "fork-resolved.json"), &f) != nil {
		return nil
	}
	return f.Resolutions
}

// IncomingDir is where a carried roster file may be dropped.
func (s *Store) IncomingDir() string { return filepath.Join(s.dir, "incoming") }
