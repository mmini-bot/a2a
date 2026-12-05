package delegation

// Item 4 of batch eight: the accounting for a Keeper grant and the delegations
// that rest on it. Batch thirteen adds: Keeper authority is an argument (item
// 1); each hop is bounded by the tightest of grant and parent, the first hop is
// bounded by the grant's slice, purpose is inherited, datasets are named and
// clearance uses the message's label (item 2); persistence is per hop and an
// audit that does not land cancels the operation (item 3).

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/ids"
)

const testDataset = "orders"

type testKeys struct {
	m map[string]ed25519.PrivateKey
}

func newTestKeys(t *testing.T, nodes ...string) *testKeys {
	t.Helper()
	k := &testKeys{m: map[string]ed25519.PrivateKey{}}
	for _, n := range nodes {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k.m[n] = priv
	}
	return k
}

func (k *testKeys) lookup(node string) (ed25519.PublicKey, bool) {
	priv, ok := k.m[node]
	if !ok {
		return nil, false
	}
	return priv.Public().(ed25519.PublicKey), true
}

// auditSink collects audit events for assertions.
type auditSink struct{ events []map[string]any }

func (a *auditSink) sink(ev map[string]any) error {
	cp := map[string]any{}
	for k, v := range ev {
		cp[k] = v
	}
	a.events = append(a.events, cp)
	return nil
}

func (a *auditSink) find(event string) []map[string]any {
	var out []map[string]any
	for _, e := range a.events {
		if e["event"] == event {
			out = append(out, e)
		}
	}
	return out
}

func (k *testKeys) names() []string {
	out := make([]string, 0, len(k.m))
	for n := range k.m {
		out = append(out, n)
	}
	return out
}

// fakeFacts is a roster the test controls: which sequence names which members,
// which node held Keeper authority under each sequence, and which sequence is
// current. It is the ledger's view of the signed roster, and the tests move it
// to model a Keeper leaving the roster or authority changing hands.
type fakeFacts struct {
	seqs    map[uint64][]string
	keepers map[uint64]string
	keys    *testKeys
	cur     uint64
}

func (f *fakeFacts) MemberAt(seq uint64, node string) (member, known bool) {
	members, ok := f.seqs[seq]
	if !ok {
		return false, false
	}
	for _, m := range members {
		if m == node {
			return true, true
		}
	}
	return false, true
}

func (f *fakeFacts) CurrentSeq() uint64 { return f.cur }

func (f *fakeFacts) KeeperAt(seq uint64) (string, bool) {
	if _, ok := f.seqs[seq]; !ok {
		return "", false
	}
	return f.keepers[seq], true
}

func (f *fakeFacts) KeyAt(seq uint64, node string) (ed25519.PublicKey, bool) {
	member, known := f.MemberAt(seq, node)
	if !known || !member {
		return nil, false
	}
	return f.keys.lookup(node)
}

// rosterFor is the roster a fresh test ledger checks against: sequence 1 names
// every test node, and "keeper" holds Keeper authority there when the test made
// such a node.
func rosterFor(keys *testKeys, cur uint64) *fakeFacts {
	f := &fakeFacts{seqs: map[uint64][]string{1: keys.names()}, keepers: map[uint64]string{}, keys: keys, cur: cur}
	if _, ok := keys.m["keeper"]; ok {
		f.keepers[1] = "keeper"
	}
	return f
}

func (f *fakeFacts) remove(seq uint64, node string) {
	var keep []string
	for _, m := range f.seqs[seq] {
		if m != node {
			keep = append(keep, m)
		}
	}
	f.seqs[seq] = keep
}

func inHour() string { return ids.Format(time.Now().Add(time.Hour)) }

// testClearance is the ordered ladder this package's tests use. The package
// does not decide clearance policy; a test that needs one states one.
func testClearance(data, worker string) error {
	rank := map[string]int{"public": 0, "internal": 1, "secret": 2}
	d, ok := rank[data]
	if !ok {
		return fmt.Errorf("no such data label %q", data)
	}
	w, ok := rank[worker]
	if !ok {
		return fmt.Errorf("no such clearance %q", worker)
	}
	if w < d {
		return fmt.Errorf("%q is below %q", worker, data)
	}
	return nil
}

func newLedger(t *testing.T, keys *testKeys, sink *auditSink) *Ledger {
	t.Helper()
	l, err := Open(t.TempDir(), keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	l.SetRosterFacts(rosterFor(keys, 1))
	l.SetClearance(testClearance)
	return l
}

// grantSlice is what a grant authorizes: two blobs and two full datasets' rows
// a hundred either side, so a test can narrow a record inside it.
func grantSlice() Slice {
	return Slice{Blobs: []string{"sha256:aa", "sha256:bb"},
		Rows: []RowRange{{Dataset: testDataset, From: 0, To: 100}}}
}

func recordSlice() Slice {
	return Slice{Blobs: []string{"sha256:aa"}, Rows: []RowRange{{Dataset: testDataset, From: 10, To: 20}}}
}

// grantTo records a Keeper grant for requester, allowing re-delegation to the
// given nodes (nil for a grant that does not allow it).
func grantTo(t *testing.T, l *Ledger, keys *testKeys, keeper, requester string, allow ...string) string {
	t.Helper()
	return grantExpiring(t, l, keys, keeper, requester, time.Hour, allow...)
}

func grantExpiring(t *testing.T, l *Ledger, keys *testKeys, keeper, requester string, d time.Duration, allow ...string) string {
	t.Helper()
	g := &Grant{Keeper: keeper, Requester: requester, Purpose: "settle a reconciliation query",
		Dataset: testDataset, Slice: grantSlice(), RosterSeq: 1,
		ExpiresAt: ids.Format(time.Now().Add(d)), Redelegate: allow != nil, Allow: allow}
	raw, err := SignGrant(g, keys.m[keeper])
	if err != nil {
		t.Fatal(err)
	}
	id, err := l.AddGrant(raw)
	if err != nil {
		t.Fatalf("grant: %v", err)
	}
	return id
}

func signedRecord(t *testing.T, keys *testKeys, delegator string, r *Record) []byte {
	t.Helper()
	r.Delegator = delegator
	if r.Purpose == "" {
		r.Purpose = "settle a reconciliation query"
	}
	// Batch twenty, item 5: the label and the worker's clearance are inside
	// the signature. The fixture states them the way a caller would; a test
	// that wants them missing signs the document itself (signRecordRaw).
	if r.DataLabel == "" {
		r.DataLabel = "internal"
	}
	if r.WorkerClearance == "" {
		r.WorkerClearance = "internal"
	}
	if r.ExpiresAt != "" && r.IssuedAt == "" {
		r.IssuedAt = ids.Format(time.Now().Add(-time.Minute))
	}
	raw, err := SignRecord(r, keys.m[delegator])
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// signRecordRaw signs a record exactly as it stands, without the checks
// SignRecord applies: it is how a test offers the ledger a document no signer
// would build, to prove the ledger refuses it on its own.
func signRecordRaw(t *testing.T, keys *testKeys, delegator string, r *Record) []byte {
	t.Helper()
	r.V = 1
	r.Delegator = delegator
	if r.IssuedAt == "" {
		r.IssuedAt = ids.Now()
	}
	r.Sig = ""
	raw, err := marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	c, err := canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(keys.m[delegator], c))
	out, err := marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func delegate(t *testing.T, l *Ledger, raw []byte) (string, error) {
	t.Helper()
	return l.Delegate(raw, "", "")
}

// A grant, one hop, and the audit: the record names the exact slice, no
// message body is needed to reconstruct who gave what to whom, and persisting
// is off unless the record asks for it.
func TestDelegationAccountingOneHop(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker", "stranger")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")

	raw := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})
	recID, err := delegate(t, l, raw)
	if err != nil {
		t.Fatalf("delegation: %v", err)
	}
	if recID == "" {
		t.Fatalf("no record id")
	}

	ch, err := l.ChainOf(recID)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Requester != "steward" || ch.Worker != "worker" || len(ch.Steps) != 1 {
		t.Fatalf("chain is requester=%q worker=%q steps=%d", ch.Requester, ch.Worker, len(ch.Steps))
	}
	if got := ch.Steps[0].Slice; got.Blobs[0] != "sha256:aa" || got.Rows[0] != (RowRange{testDataset, 10, 20}) {
		t.Fatalf("the chain does not carry the exact slice: %+v", got)
	}
	if ch.WorkerPersist {
		t.Fatalf("a record without the persist flag produced a persisting delegation")
	}
	if len(sink.find("delegation_persist")) != 0 {
		t.Fatalf("persisting was audited although nobody asked for it: %v", sink.find("delegation_persist"))
	}
	ev := sink.find("delegation")
	if len(ev) != 1 || ev[0]["worker"] != "worker" || ev[0]["grant"] != grantID {
		t.Fatalf("the delegation event is %v", ev)
	}
}

// Persisting is never the default, and when it is asked for it is audited in
// its own event.
func TestPersistingMustBeAskedForAndIsAudited(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")

	raw := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker",
		Slice: recordSlice(), Persist: true})
	recID, err := delegate(t, l, raw)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := l.ChainOf(recID)
	if err != nil {
		t.Fatal(err)
	}
	if !ch.WorkerPersist {
		t.Fatalf("a record that asked to persist did not")
	}
	ev := sink.find("delegation_persist")
	if len(ev) != 1 || ev[0]["worker"] != "worker" {
		t.Fatalf("persisting was not audited on its own: %v", ev)
	}
}

// A chain through a middle node: requester -> steward -> worker, reconstructed
// from parent links and signers alone.
func TestChainedDelegationReconstructsRequesterStewardWorker(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "mid", "worker")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "mid", "worker")

	first, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "mid",
		Slice: Slice{Blobs: []string{"sha256:aa", "sha256:bb"}, Rows: []RowRange{{Dataset: testDataset, From: 0, To: 100}}}}))
	if err != nil {
		t.Fatalf("first hop: %v", err)
	}
	second, err := delegate(t, l, signedRecord(t, keys, "mid", &Record{Grant: grantID, Parent: first, Worker: "worker",
		Slice: Slice{Blobs: []string{"sha256:bb"}, Rows: []RowRange{{Dataset: testDataset, From: 40, To: 60}}}}))
	if err != nil {
		t.Fatalf("second hop: %v", err)
	}
	ch, err := l.ChainOf(second)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Requester != "steward" || ch.Worker != "worker" || len(ch.Steps) != 2 {
		t.Fatalf("chain is requester=%q worker=%q steps=%d", ch.Requester, ch.Worker, len(ch.Steps))
	}
	if ch.Steps[0].Delegator != "steward" || ch.Steps[0].Worker != "mid" ||
		ch.Steps[1].Delegator != "mid" || ch.Steps[1].Worker != "worker" {
		t.Fatalf("the chain reads %+v", ch.Steps)
	}
	if got := ch.Steps[1].Slice; got.Rows[0] != (RowRange{testDataset, 40, 60}) {
		t.Fatalf("the last hop's slice is %+v", got)
	}
}

// Every refusal names its reason, is audited with it, and leaves nothing
// recorded.
func TestRefusalsAreNamedAndAudited(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker", "stranger")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker", "stranger")

	noRedelegate := grantTo(t, l, keys, "keeper", "steward")

	// A grant that is live when it is recorded and past its end when the data
	// would move: batch twenty, item 7 refuses an already-expired grant at
	// admission, so the window is reached by moving the clock.
	shortLived := grantExpiring(t, l, keys, "keeper", "steward", 10*time.Minute, "worker")

	first, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "stranger",
		Slice: recordSlice()}))
	if err != nil {
		t.Fatal(err)
	}

	in1 := func(r *Record) []byte {
		r.Slice = Slice{Rows: []RowRange{{Dataset: testDataset, From: 1, To: 1}}}
		return signedRecord(t, keys, "steward", r)
	}
	cases := []struct {
		name string
		raw  []byte
		want string
	}{
		{"not allowed to re-delegate", in1(&Record{Grant: noRedelegate, Worker: "worker"}), ReasonNotRedelegable},
		{"worker not on the list", in1(&Record{Grant: grantID, Worker: "keeper"}), ReasonWorkerNotListed},
		{"not the holder", signedRecord(t, keys, "stranger", &Record{Grant: grantID, Worker: "worker",
			Slice: Slice{Rows: []RowRange{{Dataset: testDataset, From: 1, To: 1}}}}), ReasonNotTheHolder},
		{"slice widened", signedRecord(t, keys, "stranger", &Record{Grant: grantID, Parent: first, Worker: "worker",
			Slice: Slice{Rows: []RowRange{{Dataset: testDataset, From: 5, To: 25}}}}), ReasonSliceWidened},
		{"empty slice", signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker"}), ReasonEmptySlice},
		{"unknown grant", in1(&Record{Grant: "sha256:0000", Worker: "worker"}), ReasonUnknownGrant},
	}
	for _, c := range cases {
		before := len(sink.events)
		if _, err := delegate(t, l, c.raw); Refused(err) != c.want {
			t.Fatalf("%s: refused %q (%v), want %q", c.name, Refused(err), err, c.want)
		}
		var audited bool
		for _, ev := range sink.events[before:] {
			if ev["event"] == "delegation_refused" && ev["reason"] == c.want {
				audited = true
			}
		}
		if !audited {
			t.Fatalf("%s: the refusal was not audited with its reason", c.name)
		}
	}

	// The clock moves past the short-lived grant's end: at use it is refused,
	// and the sentence names both times (batch nineteen, item 4).
	realNow := l.now
	l.now = func() time.Time { return time.Now().Add(time.Hour) }
	_, err = delegate(t, l, in1(&Record{Grant: shortLived, Worker: "worker"}))
	l.now = realNow
	if Refused(err) != ReasonGrantExpired {
		t.Fatalf("a transit under an expired grant was refused %q (%v), want %q", Refused(err), err, ReasonGrantExpired)
	}
	if !strings.Contains(err.Error(), "being used at") {
		t.Fatalf("the refusal does not name the moment of use: %v", err)
	}

	// A signature that does not verify.
	raw := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["worker"] = "keeper"
	tampered, _ := json.Marshal(doc)
	if _, err := delegate(t, l, tampered); Refused(err) != ReasonBadSignature {
		t.Fatalf("a tampered record was refused %q, want %q", Refused(err), ReasonBadSignature)
	}

	if got := len(l.records); got != 1 {
		t.Fatalf("%d records are stored, want the 1 that was accepted", got)
	}
}

// The grant itself has to be signed by the Keeper in the roster.
func TestGrantMustBeSignedByTheKeeper(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)

	g := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset, Slice: grantSlice(), RosterSeq: 1, ExpiresAt: inHour()}
	raw, err := SignGrant(g, keys.m["steward"]) // wrong signer
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AddGrant(raw); Refused(err) != ReasonBadSignature {
		t.Fatalf("a grant signed by another node was refused %q, want %q", Refused(err), ReasonBadSignature)
	}
	if len(sink.find("delegation_refused")) != 1 {
		t.Fatalf("the refusal was not audited")
	}
	if !strings.Contains(sink.find("delegation_refused")[0]["detail"].(string), "does not verify") {
		t.Fatalf("the audit does not say the signature failed: %v", sink.find("delegation_refused")[0])
	}
}

// ---- item 1: Keeper authority is who may sign, not what the document says ----

// A member that can act as a worker must not be able to issue a Keeper grant by
// naming itself Keeper. The refusal names the authority problem.
func TestMemberCannotIssueAKeeperGrantNamingItself(t *testing.T) {
	keys := newTestKeys(t, "keeper", "member")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)

	// "member" is a roster node and signs a grant that names itself Keeper and
	// requester.
	g := &Grant{Keeper: "member", Requester: "member", Purpose: "x", Dataset: testDataset, Slice: grantSlice(), RosterSeq: 1, ExpiresAt: inHour()}
	raw, err := SignGrant(g, keys.m["member"])
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.AddGrant(raw)
	if Refused(err) != ReasonNotTheKeeper {
		t.Fatalf("a member naming itself Keeper was refused %q (%v), want %q", Refused(err), err, ReasonNotTheKeeper)
	}
	if !strings.Contains(err.Error(), "\"keeper\"") || !strings.Contains(err.Error(), "designates") {
		t.Fatalf("the refusal does not name the roster's Keeper and the one the grant claims: %v", err)
	}
	// Even naming the real Keeper, a Keeper may not be its own requester.
	g2 := &Grant{Keeper: "keeper", Requester: "keeper", Purpose: "x", Dataset: testDataset, Slice: grantSlice(), RosterSeq: 1, ExpiresAt: inHour()}
	raw2, err := SignGrant(g2, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AddGrant(raw2); Refused(err) != ReasonKeeperIsRequester {
		t.Fatalf("a Keeper naming itself requester was refused %q, want %q", Refused(err), ReasonKeeperIsRequester)
	}
	// No roster to resolve an authority against is a refusal, not trust.
	bare, err := Open(t.TempDir(), keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bare.AddGrant(raw2); Refused(err) != ReasonRosterUnbound {
		t.Fatalf("a grant offered to a ledger with no roster was refused %q, want %q", Refused(err), ReasonRosterUnbound)
	}
}

// ---- item 2: each hop is bounded by the tightest of grant and parent ----

// An omitted child expiry inherits the parent's deadline, never the grant's
// later one; an explicit child expiry may not exceed either.
func TestChildExpiryIsBoundedByParentAndGrant(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "mid", "worker")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)
	grantID := grantExpiring(t, l, keys, "keeper", "steward", time.Hour, "mid", "worker")
	parentExp := ids.Format(time.Now().Add(10 * time.Minute))

	first, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "mid",
		Slice: recordSlice(), ExpiresAt: parentExp}))
	if err != nil {
		t.Fatalf("parent hop: %v", err)
	}

	// Explicit child expiry past the parent is refused.
	past := ids.Format(time.Now().Add(30 * time.Minute))
	if _, err := delegate(t, l, signedRecord(t, keys, "mid", &Record{Grant: grantID, Parent: first, Worker: "worker",
		Slice: recordSlice(), ExpiresAt: past})); Refused(err) != ReasonBadDocument {
		t.Fatalf("a child outliving its parent was refused %q (%v), want %q", Refused(err), err, ReasonBadDocument)
	}

	// Omitted child expiry inherits the parent's 10 minutes, not the grant's
	// hour.
	second, err := delegate(t, l, signedRecord(t, keys, "mid", &Record{Grant: grantID, Parent: first, Worker: "worker",
		Slice: recordSlice()}))
	if err != nil {
		t.Fatalf("child hop with inherited expiry: %v", err)
	}
	ch, err := l.ChainOf(second)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ids.Parse(parentExp)
	if ch.WorkerExpiresAt.After(want.Add(time.Second)) {
		t.Fatalf("an omitted child expiry inherited %v, want no later than the parent's %v",
			ch.WorkerExpiresAt, want)
	}
}

// An omitted expiry inherits the tightest deadline in the whole ancestry, not
// the grant's: a grandparent's shorter deadline bounds a hop three levels down,
// and a hop that tries to outlive it is refused.
func TestInheritedExpiryPropagatesThroughAnIntermediateHop(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "mid", "worker", "helper")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)
	grantID := grantExpiring(t, l, keys, "keeper", "steward", time.Hour, "mid", "worker", "helper")
	short := ids.Format(time.Now().Add(10 * time.Minute))

	first, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "mid",
		Slice: recordSlice(), ExpiresAt: short}))
	if err != nil {
		t.Fatalf("first hop: %v", err)
	}
	// The middle hop omits its expiry: it inherits the grandparent's 10 minutes.
	second, err := delegate(t, l, signedRecord(t, keys, "mid", &Record{Grant: grantID, Parent: first, Worker: "worker",
		Slice: recordSlice()}))
	if err != nil {
		t.Fatalf("second hop: %v", err)
	}
	// A hop three levels down may not claim 30 minutes: its parent (the middle
	// hop) inherited 10, so 30 would outlive the ancestry even though it is
	// inside the one-hour grant.
	thirty := ids.Format(time.Now().Add(30 * time.Minute))
	if _, err := delegate(t, l, signedRecord(t, keys, "worker", &Record{Grant: grantID, Parent: second, Worker: "helper",
		Slice: recordSlice(), ExpiresAt: thirty})); Refused(err) != ReasonBadDocument {
		t.Fatalf("a hop outliving its inherited grandparent deadline was refused %q (%v), want %q",
			Refused(err), err, ReasonBadDocument)
	}
	// Omitting the expiry is fine, and the chain reports the inherited 10
	// minutes.
	third, err := delegate(t, l, signedRecord(t, keys, "worker", &Record{Grant: grantID, Parent: second, Worker: "helper",
		Slice: recordSlice()}))
	if err != nil {
		t.Fatalf("third hop: %v", err)
	}
	ch, err := l.ChainOf(third)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ids.Parse(short)
	if ch.WorkerExpiresAt.After(want.Add(time.Second)) {
		t.Fatalf("an omitted expiry three hops down inherited %v, past the grandparent's %v",
			ch.WorkerExpiresAt, want)
	}
}

// An already-expired parent's worker may not create a child. The parent is live
// when recorded (batch twenty, item 7 refuses an expired one at admission) and
// the clock moves past its end.
func TestExpiredParentCannotDelegateOnwards(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "mid", "worker")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "mid", "worker")

	first, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "mid",
		Slice: recordSlice(), ExpiresAt: ids.Format(time.Now().Add(2 * time.Minute))}))
	if err != nil {
		t.Fatalf("parent hop: %v", err)
	}
	realNow := l.now
	l.now = func() time.Time { return time.Now().Add(5 * time.Minute) }
	_, err = delegate(t, l, signedRecord(t, keys, "mid", &Record{Grant: grantID, Parent: first, Worker: "worker", Slice: recordSlice()}))
	l.now = realNow
	if Refused(err) != ReasonParentExpired {
		t.Fatalf("a child under an expired parent was refused %q (%v), want %q", Refused(err), err, ReasonParentExpired)
	}
}

// Slice containment applies at the first hop too, against the grant's slice,
// and a row of another dataset is never inside even when the numbers fit.
func TestFirstHopSliceIsBoundedByTheGrant(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")

	// Outside the grant's rows.
	if _, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker",
		Slice: Slice{Rows: []RowRange{{Dataset: testDataset, From: 50, To: 500}}}})); Refused(err) != ReasonSliceWidened {
		t.Fatalf("a first hop past the grant's rows was refused %q, want %q", Refused(err), ReasonSliceWidened)
	}
	// Same numbers, different dataset: not covered.
	if _, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker",
		Slice: Slice{Rows: []RowRange{{Dataset: "payroll", From: 10, To: 20}}}})); Refused(err) != ReasonSliceWidened {
		t.Fatalf("a row naming a different dataset was refused %q, want %q", Refused(err), ReasonSliceWidened)
	}
	// A blob the grant does not name.
	if _, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker",
		Slice: Slice{Blobs: []string{"sha256:cc"}}})); Refused(err) != ReasonSliceWidened {
		t.Fatalf("a blob the grant does not name was refused %q, want %q", Refused(err), ReasonSliceWidened)
	}
}

// Purpose is inherited exactly and may not be rewritten.
func TestPurposeIsInheritedExactly(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")

	raw := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})
	raw = resignPurpose(t, keys, raw, "steward", "a much wider purpose")
	if _, err := delegate(t, l, raw); Refused(err) != ReasonPurposeChanged {
		t.Fatalf("a rewritten purpose was refused %q (%v), want %q", Refused(err), err, ReasonPurposeChanged)
	}
}

// resignPurpose re-signs a record with a different purpose. It unmarshals the
// signed bytes, changes only purpose, and signs again, so the test changes a
// field the ledger must refuse rather than forge a bad signature.
func resignPurpose(t *testing.T, keys *testKeys, raw []byte, delegator, purpose string) []byte {
	t.Helper()
	var r Record
	if err := unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	r.Purpose = purpose
	r.Sig = ""
	out, err := SignRecord(&r, keys.m[delegator])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// ---- item 2: clearance is inside the signature (batch twenty, item 5) ----

func TestClearanceIsNamedInTheSignatureAndDisagreementIsRefused(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")

	// A record with no label cannot even be built, and one that is offered
	// anyway is refused by the ledger with its own reason: silence is not a
	// permissive label.
	if _, err := SignRecord(&Record{Grant: grantID, Delegator: "steward", Worker: "worker",
		Purpose: "settle a reconciliation query", Slice: recordSlice(), WorkerClearance: "internal"}, keys.m["steward"]); err == nil {
		t.Fatalf("a record with no data_label was signed")
	}
	empty := signRecordRaw(t, keys, "steward", &Record{Grant: grantID, Worker: "worker",
		Purpose: "settle a reconciliation query", Slice: recordSlice(), WorkerClearance: "internal"})
	if _, err := delegate(t, l, empty); Refused(err) != ReasonClearanceUnbound {
		t.Fatalf("a record with no data_label was refused %q (%v), want %q", Refused(err), err, ReasonClearanceUnbound)
	}

	// The record says the data is secret; the message it moves says internal.
	secret := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker",
		Slice: recordSlice(), DataLabel: "secret", WorkerClearance: "secret"})
	if _, err := l.Delegate(secret, "internal", ""); Refused(err) != ReasonClearance {
		t.Fatalf("a record labelled %q over a message labelled %q was refused %q, want %q", "secret", "internal", Refused(err), ReasonClearance)
	}
	// The record gives the worker "internal"; the roster says "secret".
	if _, err := l.Delegate(secret, "", "internal"); Refused(err) != ReasonClearance {
		t.Fatalf("a record whose clearance disagrees with the roster was refused %q, want %q", Refused(err), ReasonClearance)
	}
	// The worker's clearance is below the label: the policy refuses it.
	low := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker",
		Slice: recordSlice(), DataLabel: "secret", WorkerClearance: "internal"})
	if _, err := delegate(t, l, low); Refused(err) != ReasonClearance {
		t.Fatalf("a worker below the label was refused %q (%v), want %q", Refused(err), err, ReasonClearance)
	}
	// The same record with the clearance the data needs is accepted.
	if _, err := l.Delegate(secret, "secret", "secret"); err != nil {
		t.Fatalf("a properly cleared delegation was refused: %v", err)
	}

	// Without a comparison policy the ledger refuses rather than guesses.
	bare, err := Open(t.TempDir(), keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	bare.SetRosterFacts(rosterFor(keys, 1))
	bareGrant := grantTo(t, bare, keys, "keeper", "steward", "worker")
	fresh := signedRecord(t, keys, "steward", &Record{Grant: bareGrant, Worker: "worker",
		Slice: recordSlice(), DataLabel: "internal", WorkerClearance: "internal"})
	if _, err := bare.Delegate(fresh, "", ""); Refused(err) != ReasonClearance {
		t.Fatalf("labelled data with no comparison policy was refused %q (%v), want %q", Refused(err), err, ReasonClearance)
	}
}

// ---- item 3: persistence is the worker's own hop's decision ----

func TestWorkerPersistenceIsNotOredFromAnEarlierHop(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "mid", "worker")
	sink := &auditSink{}
	l := newLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "mid", "worker")

	first, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "mid",
		Slice: recordSlice(), Persist: true}))
	if err != nil {
		t.Fatal(err)
	}
	second, err := delegate(t, l, signedRecord(t, keys, "mid", &Record{Grant: grantID, Parent: first, Worker: "worker",
		Slice: recordSlice(), Persist: false}))
	if err != nil {
		t.Fatal(err)
	}
	ch, err := l.ChainOf(second)
	if err != nil {
		t.Fatal(err)
	}
	if ch.WorkerPersist {
		t.Fatalf("the worker was reported allowed to persist because an earlier hop opted in; its own record says false")
	}
	if !ch.Steps[0].Persist || ch.Steps[1].Persist {
		t.Fatalf("per-hop persist values are %v/%v, want true/false", ch.Steps[0].Persist, ch.Steps[1].Persist)
	}
}

// ---- item 3: an audit write that does not land cancels the operation ----

type failingSink struct{}

func (failingSink) sink(map[string]any) error { return errors.New("audit disk full") }

func TestAuditFailureCancelsTheGrantAndLeavesNoHalfState(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward")
	dir := t.TempDir()
	l, err := Open(dir, keys.lookup, failingSink{}.sink)
	if err != nil {
		t.Fatal(err)
	}
	l.SetRosterFacts(rosterFor(keys, 1))
	g := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset, Slice: grantSlice(), RosterSeq: 1, ExpiresAt: inHour()}
	raw, err := SignGrant(g, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AddGrant(raw); err == nil {
		t.Fatalf("a grant whose audit line did not land was accepted")
	}
	if len(l.Grants()) != 0 {
		t.Fatalf("the grant is still in the ledger after a failed audit")
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "state", "delegation", "grants"))
	if len(ents) != 0 {
		t.Fatalf("%d grant file(s) survived a failed audit", len(ents))
	}
}

func TestAuditFailureCancelsTheDelegationAndLeavesNoHalfState(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	dir := t.TempDir()
	sink := &auditSink{}
	// A ledger that records fine until the delegator is known, then fails.
	l, err := Open(dir, keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	l.SetRosterFacts(rosterFor(keys, 1))
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")
	l.audit = failingSink{}.sink
	raw := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})
	if _, err := delegate(t, l, raw); err == nil {
		t.Fatalf("a delegation whose audit line did not land was accepted")
	}
	if len(l.records) != 0 {
		t.Fatalf("the record is still in the ledger after a failed audit")
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "state", "delegation", "records"))
	if len(ents) != 0 {
		t.Fatalf("%d record file(s) survived a failed audit", len(ents))
	}
}
