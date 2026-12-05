package daemon

// Batch nineteen, part A, proved over the wire: two daemons on loopback, each
// with its own local API, its own ledger and its own copy of the signed roster.
// Nothing here calls the ledger directly - every answer is the answer an
// operator or an agent would get from `a2a` on that node.
//
// The five rules of part A, each driven through the real HTTP door:
//
//  1. an authorisation is bound to the roster it was issued under: a sequence
//     the node never held is refused as that, and a Keeper who is removed from
//     the roster cannot carry a transit it could have carried a minute earlier;
//  2. one transit per authorisation, decided from the ledger's own records;
//  3. the ledger's order is provable, and a removed tail reads as truncation
//     rather than as a clean end of file;
//  4. expiry is enforced when the data would be released, naming both times;
//  5. every refusal names its reason code and the ledger position it was
//     decided at.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/delegation"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

// localDoor is one node's local API: where it listens, and the operator bearer.
type localDoor struct {
	addr  string
	token string
}

func startDoor(t *testing.T, w *wireNode) localDoor {
	t.Helper()
	st, err := agenttok.Open(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	w.agents = st
	if w.delegations == nil {
		// What daemon.Run does at start: the ledger, with the roster it checks
		// authorisations against.
		led, err := delegation.Open(w.dir, w.rosterSignKey, func(ev map[string]any) error {
			w.audit(ev)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		led.SetRosterFacts(rosterFactsAt{rs: w.rs})
		// A clearance policy, the way an operator would install one: the
		// ledger does not invent it, and without one every labelled
		// delegation is refused (batch twenty, item 5).
		led.SetClearance(func(data, worker string) error {
			if data == "" || worker == "" || data != worker {
				return fmt.Errorf("clearance %q does not cover label %q", worker, data)
			}
			return nil
		})
		w.delegations = led
	}
	srv, err := w.startLocalAPI()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	addr, err := os.ReadFile(filepath.Join(w.dir, "run", "api.addr"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := os.ReadFile(filepath.Join(w.dir, "run", "api.token"))
	if err != nil {
		t.Fatal(err)
	}
	return localDoor{addr: strings.TrimSpace(string(addr)), token: strings.TrimSpace(string(tok))}
}

func (d localDoor) do(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://"+d.addr+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

// grantFor builds an authorisation the Keeper will sign: the dataset, the exact
// slice, the roster sequence it is issued under and its window.
func grantFor(keeperID, requesterID string, seq uint64, issued, expires time.Time) delegation.Grant {
	return delegation.Grant{V: 1, Keeper: keeperID, Requester: requesterID, Purpose: "settle a reconciliation query",
		Dataset: "orders", RosterSeq: seq, IssuedAt: ids.Format(issued), ExpiresAt: ids.Format(expires),
		Redelegate: true, Allow: []string{keeperID, requesterID},
		Slice: delegation.Slice{Blobs: []string{"sha256:aa"},
			Rows: []delegation.RowRange{{Dataset: "orders", From: 0, To: 10}}}}
}

func transitFor(grantID, delegator, worker string) delegation.Record {
	return delegation.Record{V: 1, Grant: grantID, Delegator: delegator, Worker: worker,
		Purpose: "settle a reconciliation query",
		// The clearance decision is inside the signature (batch twenty, item
		// 5): a record that names neither is refused, not read as "no
		// restriction".
		DataLabel: "internal", WorkerClearance: "internal",
		Slice: delegation.Slice{Blobs: []string{"sha256:aa"}, Rows: []delegation.RowRange{{Dataset: "orders", From: 0, To: 5}}}}
}

// postGrant signs a grant with the Keeper's own node key and offers it to a
// node's ledger.
func postGrant(t *testing.T, door localDoor, keeper *wireNode, g delegation.Grant) (int, []byte) {
	t.Helper()
	raw, err := delegation.SignGrant(&g, keeper.keys.Sign)
	if err != nil {
		t.Fatalf("sign grant: %v", err)
	}
	return door.do(t, http.MethodPost, "/local/v1/delegation/grant",
		map[string]any{"keeper": g.Keeper, "grant": json.RawMessage(raw)})
}

func postRecord(t *testing.T, door localDoor, delegator *wireNode, r delegation.Record) (int, []byte) {
	t.Helper()
	raw, err := delegation.SignRecord(&r, delegator.keys.Sign)
	if err != nil {
		t.Fatalf("sign record: %v", err)
	}
	return door.do(t, http.MethodPost, "/local/v1/delegation/record",
		map[string]any{"record": json.RawMessage(raw)})
}

func grantIDOf(t *testing.T, body []byte) string {
	t.Helper()
	var resp struct {
		Grant string `json:"grant"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Grant == "" {
		t.Fatalf("grant response is %s (%v)", body, err)
	}
	return resp.Grant
}

func recordIDOf(t *testing.T, body []byte) string {
	t.Helper()
	var resp struct {
		Record string `json:"record"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Record == "" {
		t.Fatalf("record response is %s (%v)", body, err)
	}
	return resp.Record
}

func TestLedgerOverTheWireHoldsEveryPartARule(t *testing.T) {
	a, b, k, _ := newWirePair(t) // a is the Keeper, b the requester
	doorA := startDoor(t, a)
	doorB := startDoor(t, b)
	now := time.Now()
	aID, bID := a.cfg.NodeID, b.cfg.NodeID

	// ---- item 1a: a sequence this node never held is refused as that ----
	status, body := postGrant(t, doorB, a, grantFor(aID, bID, 9, now, now.Add(time.Hour)))
	if status != http.StatusConflict {
		t.Fatalf("a grant naming roster seq 9 (never installed): HTTP %d (%s), want 409", status, body)
	}
	if !strings.Contains(string(body), delegation.ReasonRosterSeqUnknown) {
		t.Fatalf("the answer does not name %q: %s", delegation.ReasonRosterSeqUnknown, body)
	}

	// ---- item 7 (batch twenty): an already-expired authorisation is refused
	// at admission, naming the time, and never enters the ledger ----
	status, body = postGrant(t, doorB, a, grantFor(aID, bID, 1, now.Add(-3*time.Hour), now.Add(-2*time.Hour)))
	if status != http.StatusConflict || !strings.Contains(string(body), delegation.ReasonGrantExpired) {
		t.Fatalf("recording an already-expired authorisation: HTTP %d (%s), want 409 naming %q",
			status, body, delegation.ReasonGrantExpired)
	}
	if !strings.Contains(string(body), "refused at admission") {
		t.Fatalf("the refusal does not say it was refused at admission: %s", body)
	}

	// ---- item 2: one transit per authorisation ----
	status, body = postGrant(t, doorB, a, grantFor(aID, bID, 1, now, now.Add(time.Hour)))
	if status != http.StatusOK {
		t.Fatalf("recording an authorisation: HTTP %d (%s)", status, body)
	}
	liveID := grantIDOf(t, body)

	first := transitFor(liveID, bID, aID)
	firstRaw, err := delegation.SignRecord(&first, b.keys.Sign)
	if err != nil {
		t.Fatalf("sign record: %v", err)
	}
	postRecordBytes := func(raw []byte) (int, []byte) {
		return doorB.do(t, http.MethodPost, "/local/v1/delegation/record",
			map[string]any{"record": json.RawMessage(raw)})
	}
	status, body = postRecordBytes(firstRaw)
	if status != http.StatusOK {
		t.Fatalf("the one transit was refused: HTTP %d (%s)", status, body)
	}
	recID := recordIDOf(t, body)

	// A message may name that record, and the daemon accepts the link.
	if status, body := doorB.do(t, http.MethodPost, "/local/v1/send", map[string]any{
		"to": aID, "text": "the slice you asked for", "delegation": recID}); status != http.StatusOK {
		t.Fatalf("sending under the recorded transit: HTTP %d (%s)", status, body)
	}

	// The same bytes offered again are a replay: refused as one, not answered
	// with a second success.
	status, body = postRecordBytes(firstRaw)
	if status != http.StatusConflict || !strings.Contains(string(body), delegation.ReasonGrantReplay) {
		t.Fatalf("re-offering the recorded transit: HTTP %d (%s), want 409 naming %q", status, body, delegation.ReasonGrantReplay)
	}

	// A second root record on the same authorisation is refused, even though it
	// asks for the same slice with the same fingerprint.
	second := transitFor(liveID, bID, bID)
	status, body = postRecord(t, doorB, b, second)
	if status != http.StatusConflict || !strings.Contains(string(body), delegation.ReasonGrantUsed) {
		t.Fatalf("a second transit: HTTP %d (%s), want 409 naming %q", status, body, delegation.ReasonGrantUsed)
	}
	// Item 5: the refusal names the ledger position and the tip it was checked
	// against, and the reason code is in the audit the operator can read.
	for _, want := range []string{"checked against ledger entry", "tip sha256:"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("the refusal does not name the ledger position (%q): %s", want, body)
		}
	}

	// ---- item 3: the ledger's order is intact, and the operator can see it ----
	status, body = doorB.do(t, http.MethodGet, "/local/v1/delegation/ledger", nil)
	if status != http.StatusOK {
		t.Fatalf("the ledger view: HTTP %d (%s)", status, body)
	}
	var rep delegation.JournalReport
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatalf("ledger view is not a report: %s", body)
	}
	if !rep.Intact || rep.Entries != 2 {
		t.Fatalf("the ledger after one authorisation and one transit reads intact=%v entries=%d: %s",
			rep.Intact, rep.Entries, body)
	}
	if !strings.Contains(rep.Sentence(), "ledger intact") {
		t.Fatalf("the operator's sentence is %q", rep.Sentence())
	}

	// ---- item 4: expiry is enforced when the data would be released, for a
	// grant that was live when recorded ----
	status, body = postGrant(t, doorB, a, grantFor(aID, bID, 1, now, now.Add(2*time.Second)))
	if status != http.StatusOK {
		t.Fatalf("recording a short-lived authorisation: HTTP %d (%s)", status, body)
	}
	shortID := grantIDOf(t, body)
	time.Sleep(2100 * time.Millisecond)
	status, body = postRecord(t, doorB, b, transitFor(shortID, bID, aID))
	if status != http.StatusConflict || !strings.Contains(string(body), delegation.ReasonGrantExpired) {
		t.Fatalf("a transit under an authorisation that expired after it was recorded: HTTP %d (%s), want 409 naming %q",
			status, body, delegation.ReasonGrantExpired)
	}
	for _, want := range []string{"was issued at", "being used at"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("the refusal does not say %q: %s", want, body)
		}
	}

	// ---- item 1b: a Keeper who leaves the roster cannot carry a transit ----
	// The authorisation below is issued under seq 1, where a is a member and the
	// grant verifies. Then b installs seq 2, which does not name a.
	status, body = postGrant(t, doorB, a, grantFor(aID, bID, 1, now, now.Add(time.Hour)))
	if status != http.StatusOK {
		t.Fatalf("recording the second authorisation: HTTP %d (%s)", status, body)
	}
	afterID := grantIDOf(t, body)

	cur, curRaw := b.rs.Current()
	if cur == nil {
		t.Fatalf("no current roster on b")
	}
	var onlyB []roster.Node
	for _, nd := range cur.Nodes {
		if nd.ID == bID {
			onlyB = append(onlyB, nd)
		}
	}
	next, err := roster.Sign(&roster.Roster{Nodes: onlyB}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: k.cap},
		{KeyID: roster.KeyMate, Key: k.mate},
	}, curRaw, nil)
	if err != nil {
		t.Fatalf("sign roster seq 2: %v", err)
	}
	if ok, err := b.rs.Install(next, nil); err != nil || !ok {
		t.Fatalf("install roster seq 2 without the Keeper: ok=%v err=%v", ok, err)
	}
	status, body = postRecord(t, doorB, b, transitFor(afterID, bID, bID))
	if status != http.StatusConflict || !strings.Contains(string(body), delegation.ReasonKeeperLeftRoster) {
		t.Fatalf("a transit whose Keeper left the roster: HTTP %d (%s), want 409 naming %q",
			status, body, delegation.ReasonKeeperLeftRoster)
	}

	// ---- item 3b: a removed tail is truncation, not a clean end of file ----
	// a's own ledger: one authorisation, then the last line is removed.
	if status, body := postGrant(t, doorA, a, grantFor(aID, bID, 1, now, now.Add(time.Hour))); status != http.StatusOK {
		t.Fatalf("a recording its own authorisation: HTTP %d (%s)", status, body)
	}
	if status, body := postGrant(t, doorA, a, grantFor(aID, bID, 1, now, now.Add(2*time.Hour))); status != http.StatusOK {
		t.Fatalf("a recording a second authorisation: HTTP %d (%s)", status, body)
	}
	logPath := filepath.Join(a.dir, "state", "delegation", "ledger.log")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(raw), "\n")
	if len(lines) < 3 {
		t.Fatalf("a's journal has %d parts, want two entries and a trailing newline: %q", len(lines), string(raw))
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines[:len(lines)-2], "")), 0o600); err != nil {
		t.Fatal(err)
	}
	status, body = doorA.do(t, http.MethodGet, "/local/v1/delegation/ledger", nil)
	var trunc delegation.JournalReport
	if err := json.Unmarshal(body, &trunc); err != nil {
		t.Fatalf("ledger view: %s (%v)", body, err)
	}
	if trunc.Intact || !trunc.Truncated {
		t.Fatalf("a ledger with its tail removed reads intact=%v truncated=%v: %s", trunc.Intact, trunc.Truncated, body)
	}
	if !strings.Contains(trunc.Sentence(), "DOES NOT VERIFY") {
		t.Fatalf("the operator's sentence reads %q", trunc.Sentence())
	}
	// ...and the daemon will not extend it.
	status, body = postGrant(t, doorA, a, grantFor(aID, bID, 1, now, now.Add(3*time.Hour)))
	if status != http.StatusConflict || !strings.Contains(string(body), delegation.ReasonLedgerUnsound) {
		t.Fatalf("a truncated ledger accepted a new authorisation: HTTP %d (%s)", status, body)
	}
}
