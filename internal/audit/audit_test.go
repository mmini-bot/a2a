package audit

// Tests for review finding 2.5: the offline audit may take receipt signing
// keys only from roster versions it can authenticate - signed by the pinned
// coordinator and chained by prev hash to the current roster - and must say
// when it could not use part of the history.
//
// Each test builds a real data directory: a coordinator key, this node's
// config and keys, a roster store with versions installed one by one through
// roster.Store.Install, and outbox rows holding receipts signed by the peer
// exactly as the daemon stores them.

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// bench is node "a" (the auditor) with a peer "b". The roster is the v2
// envelope signed by the routine pair: a fresh node refuses a v1 roster
// (batch eleven, item 1), and these tests build the store from empty.
type bench struct {
	t       *testing.T
	dir     string
	coordSK ed25519.PrivateKey
	coord   ed25519.PublicKey
	mateSK  ed25519.PrivateKey
	mate    ed25519.PublicKey
	a       *identity.Keys
	rs      *roster.Store
	raws    [][]byte // raws[i] is roster seq i+1, as installed
}

func newBench(t *testing.T) *bench {
	t.Helper()
	dir := t.TempDir()
	keyFile := filepath.Join(t.TempDir(), "coordinator.key")
	coordPub, err := identity.GenerateCoordinatorKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := identity.LoadEd25519(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	mateFile := filepath.Join(t.TempDir(), "mate.key")
	matePub, err := identity.GenerateCoordinatorKey(mateFile)
	if err != nil {
		t.Fatal(err)
	}
	mateSK, err := identity.LoadEd25519(mateFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Init(dir, &config.Config{NodeID: "a", APIAddr: "127.0.0.1:0", CoordinatorKey: coordPub, MateKey: matePub}); err != nil {
		t.Fatal(err)
	}
	a, err := identity.Init(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	coord := sk.Public().(ed25519.PublicKey)
	mpub, err := identity.ParseSignKey(matePub)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(dir, roster.Keyring{Captain: coord, Mate: mpub})
	if err != nil {
		t.Fatal(err)
	}
	return &bench{t: t, dir: dir, coordSK: sk, coord: coord, mateSK: mateSK, mate: mpub, a: a, rs: rs}
}

// peerKeys makes a fresh identity for node "b": each call is a new key.
func (b *bench) peerKey() *identity.Keys {
	b.t.Helper()
	k, err := identity.Init(b.t.TempDir(), "b")
	if err != nil {
		b.t.Fatal(err)
	}
	return k
}

func entry(k *identity.Keys, role string) roster.Node {
	p := k.Public()
	return roster.Node{ID: p.ID, SignKey: p.SignKey, EncKey: p.EncKey, TLSSPKI: p.TLSSPKI, Role: role}
}

// publish signs the next roster version, with a and with b holding key k,
// and installs it through the store.
func (b *bench) publish(k *identity.Keys) []byte {
	b.t.Helper()
	var prev []byte
	if len(b.raws) > 0 {
		prev = b.raws[len(b.raws)-1]
	}
	role := fmt.Sprintf("v%d", len(b.raws)+1)
	raw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{entry(b.a, ""), entry(k, role)}},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: b.coordSK}, {KeyID: roster.KeyMate, Key: b.mateSK}}, prev, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	if ok, err := b.rs.Install(raw, nil); !ok || err != nil {
		b.t.Fatalf("installing roster seq %d: %v %v", len(b.raws)+1, ok, err)
	}
	b.raws = append(b.raws, raw)
	return raw
}

func (b *bench) histFile(seq int) string {
	return filepath.Join(b.dir, "roster", "history", fmt.Sprintf("%06d.json", seq))
}

// receiptFrom is a receipt for msgID signed by peer key k, encrypted to a, as
// the daemon stores it verbatim in the outbox row.
func (b *bench) receiptFrom(k *identity.Keys, msgID string) json.RawMessage {
	b.t.Helper()
	rc := envelope.Receipt{For: msgID, Stage: envelope.StageAccepted, At: ids.Now()}
	plain, _ := json.Marshal(rc)
	encPub := b.a.Enc.PublicKey()
	p, err := envelope.Seal(plain, "application/json", encPub, identity.Fingerprint(encPub.Bytes()))
	if err != nil {
		b.t.Fatal(err)
	}
	e := &envelope.Envelope{V: envelope.Version, MsgID: ids.UUIDv7(), From: "b", To: "a", Kind: envelope.KindReceipt, InReplyTo: msgID,
		CreatedAt: ids.Now(), Deadline: ids.Format(time.Now().Add(time.Hour)), Payload: p,
		PayloadHash: envelope.PayloadHash(plain), KeyID: k.KeyID()}
	raw, err := envelope.Sign(e, k.Sign)
	if err != nil {
		b.t.Fatal(err)
	}
	return raw
}

// sent records an accepted message to b whose only receipt is signed by k.
func (b *bench) sent(k *identity.Keys) string {
	b.t.Helper()
	st, err := store.Open(b.dir)
	if err != nil {
		b.t.Fatal(err)
	}
	id := ids.UUIDv7()
	o := &store.OutRecord{MsgID: id, Peer: "b", Kind: envelope.KindText, CreatedAt: ids.Now(),
		Deadline: time.Now().Add(time.Hour), Envelope: json.RawMessage(`{"msg_id":"` + id + `","from":"a","to":"b","kind":"msg.text"}`),
		Receipts: []json.RawMessage{b.receiptFrom(k, id)}, ReceiptStages: []string{envelope.StageAccepted}}
	o.SetState(envelope.Accepted, "test")
	if err := st.PutOut(o); err != nil {
		b.t.Fatal(err)
	}
	return id
}

// verify runs the audit and returns the row for msgID.
func (b *bench) verify(msgID string) (*Report, Row) {
	b.t.Helper()
	rep, err := Verify(b.dir)
	if err != nil {
		b.t.Fatalf("audit.Verify failed: %v", err)
	}
	for _, r := range rep.Rows {
		if r.MsgID == msgID {
			return rep, r
		}
	}
	b.t.Fatalf("the audit has no row for %s", msgID)
	return nil, Row{}
}

// A history file that is well formed but signed by someone other than the
// pinned coordinator gives an attacker key to node b. A receipt signed by that
// key must not count as verified.
//
// Expected to fail on the code before the fix: peerKeys read every history
// file with roster.Parse, which checks no signature.
func TestAuditIgnoresKeysFromAHistoryFileNotSignedByTheCoordinator(t *testing.T) {
	b := newBench(t)
	honest := b.peerKey()
	b.publish(honest)
	b.publish(honest)

	attacker := b.peerKey()
	_, otherSK, _ := ed25519.GenerateKey(nil)
	forged, err := roster.SignV1(&roster.Roster{Nodes: []roster.Node{entry(b.a, ""), entry(attacker, "forged")}}, otherSK, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.histFile(7), forged, 0o644); err != nil {
		t.Fatal(err)
	}
	id := b.sent(attacker)
	_, row := b.verify(id)
	if row.Verified != 0 || len(row.Problems) == 0 {
		t.Errorf("a receipt signed with a key from a roster the coordinator never signed was accepted: verified %d, problems %v",
			row.Verified, row.Problems)
	}
}

// Coordinator-signed versions that do not chain to the current roster - one
// lying outside the chain, and one replacing a version inside it - must not
// supply keys either.
//
// Expected to fail on the code before the fix: no prev hash was checked.
func TestAuditIgnoresKeysFromVersionsThatDoNotChainToCurrent(t *testing.T) {
	t.Run("a signed version outside the chain", func(t *testing.T) {
		b := newBench(t)
		honest := b.peerKey()
		b.publish(honest)
		b.publish(honest)
		attacker := b.peerKey()
		stray, err := roster.SignV1(&roster.Roster{Nodes: []roster.Node{entry(b.a, ""), entry(attacker, "stray")}}, b.coordSK, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(b.histFile(9), stray, 0o644); err != nil {
			t.Fatal(err)
		}
		rep, row := b.verify(b.sent(attacker))
		if row.Verified != 0 {
			t.Errorf("a receipt signed with a key from a version outside the chain was accepted")
		}
		if !mentions(rep.RosterProblems, "9") {
			t.Errorf("the report does not say version file 9 was not used: %v", rep.RosterProblems)
		}
	})
	t.Run("a signed version replacing one inside the chain", func(t *testing.T) {
		b := newBench(t)
		honest := b.peerKey()
		b.publish(honest)
		b.publish(honest)
		b.publish(honest)
		attacker := b.peerKey()
		// A genuine, coordinator-signed seq 2 that follows seq 1, but is not
		// the seq 2 that seq 3 names as its parent.
		rival, err := roster.SignV1(&roster.Roster{Nodes: []roster.Node{entry(b.a, ""), entry(attacker, "rival")}}, b.coordSK, b.raws[0], nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(b.histFile(2), rival, 0o644); err != nil {
			t.Fatal(err)
		}
		rep, row := b.verify(b.sent(attacker))
		if row.Verified != 0 {
			t.Errorf("a receipt signed with a key from a version that does not chain to current was accepted")
		}
		if !mentions(rep.RosterProblems, "2") {
			t.Errorf("the report does not say version 2 was not used: %v", rep.RosterProblems)
		}
		// The honest key is in the current roster, so its receipts still verify.
		if _, row := b.verify(b.sent(honest)); row.Verified != 1 {
			t.Errorf("a receipt signed with the current key no longer verifies: %v", row.Problems)
		}
	})
}

// The honest case: b had key A in versions 1 and 2 and key B in versions 3
// and 4. Receipts signed by either verify, because both keys come from
// authenticated history, and nothing is reported missing.
//
// Expected to PASS on the code before the fix, and must keep passing.
func TestAuditAcceptsReceiptsSignedWithAnyKeyFromAuthenticatedHistory(t *testing.T) {
	b := newBench(t)
	keyA, keyB := b.peerKey(), b.peerKey()
	b.publish(keyA)
	b.publish(keyA)
	b.publish(keyB)
	b.publish(keyB)
	for name, k := range map[string]*identity.Keys{"key A (versions 1-2)": keyA, "key B (versions 3-4)": keyB} {
		rep, row := b.verify(b.sent(k))
		if row.Verified != 1 || len(row.Problems) != 0 {
			t.Errorf("%s: a receipt signed with an authenticated key did not verify: %v", name, row.Problems)
		}
		if len(rep.RosterProblems) != 0 {
			t.Errorf("%s: an intact history was reported as having problems: %v", name, rep.RosterProblems)
		}
	}
}

// Part of the history cannot be used: a version file is missing, or cannot be
// read. That is not an error that stops the audit - the rest of it is still
// worth having - but it is never silent: the report names the version, says
// why, and says that older versions were not used for receipt keys. A receipt
// whose only key came from the lost part does not verify.
//
// Expected to fail on the code before the fix: a gap was skipped silently and
// versions below it still supplied keys.
func TestAuditReportsAHistoryItCouldNotUse(t *testing.T) {
	for _, tc := range []struct {
		name, word string
		damage     func(b *bench)
	}{
		{"a version file is missing", "missing", func(b *bench) { os.Remove(b.histFile(2)) }},
		{"a version file cannot be read", "cannot be read", func(b *bench) {
			os.Remove(b.histFile(2))
			os.Mkdir(b.histFile(2), 0o700) // a directory where the file should be
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBench(t)
			old, cur := b.peerKey(), b.peerKey()
			b.publish(old)
			b.publish(old)
			b.publish(cur)
			tc.damage(b)
			rep, row := b.verify(b.sent(old))
			if row.Verified != 0 {
				t.Errorf("a receipt whose key comes only from versions below the damage was accepted")
			}
			if !mentions(rep.RosterProblems, "2") || !mentions(rep.RosterProblems, tc.word) {
				t.Errorf("the report does not name version 2 as %s: %v", tc.word, rep.RosterProblems)
			}
			if !mentions(rep.RosterProblems, "not used") {
				t.Errorf("the report does not say the older versions were not used for receipt keys: %v", rep.RosterProblems)
			}
			if _, row := b.verify(b.sent(cur)); row.Verified != 1 {
				t.Errorf("a receipt signed with the current key no longer verifies: %v", row.Problems)
			}
		})
	}
}

func mentions(lines []string, word string) bool {
	for _, l := range lines {
		if strings.Contains(l, word) {
			return true
		}
	}
	return false
}

func TestAuditSelectsMessagesByEnvelope(t *testing.T) {
	b := newBench(t)
	k := b.peerKey()
	b.publish(k)
	id := b.sent(k)
	hidden := b.sent(k)
	legacy := b.sent(k)
	mismatch := b.sent(k)
	st, err := store.Open(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateOut(id, func(o *store.OutRecord) error { o.IsReceipt = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateOut(hidden, func(o *store.OutRecord) error {
		o.Envelope = json.RawMessage(`{"msg_id":"` + hidden + `","from":"a","to":"b","kind":"delegation.protected"}`)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateOut(legacy, func(o *store.OutRecord) error {
		o.Kind = envelope.KindReceipt
		o.IsReceipt = true
		o.Envelope = json.RawMessage(`{"msg_id":"` + legacy + `","from":"a","to":"b","kind":"receipt"}`)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateOut(mismatch, func(o *store.OutRecord) error {
		o.Kind = envelope.KindReceipt
		o.Envelope = json.RawMessage(`{"msg_id":"` + mismatch + `","from":"a","to":"b","kind":"msg.text"}`)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rep, _ := b.verify(id)
	if rep.Failures != 1 || len(rep.Rows) != 2 {
		t.Fatalf("unexpected audit report: failures=%d rows=%+v", rep.Failures, rep.Rows)
	}
	found := false
	for _, row := range rep.Rows {
		if row.MsgID == legacy {
			t.Fatalf("legacy receipt row reported as a message: %+v", row)
		}
		if row.MsgID == mismatch && len(row.Problems) > 0 && strings.Contains(row.Problems[0], "does not match") {
			found = true
		}
	}
	if !found {
		t.Fatalf("mismatched row not reported: %+v", rep.Rows)
	}
}
