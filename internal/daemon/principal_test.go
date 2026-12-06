package daemon

// ARCH-341 gaps 1 and 2, at the ingress door.
//
// Gap 1 (TestHumanPrincipalSignatureMatrix) is the human principal matrix: who
// may sign for a human, over the real /v1/sync door with real TLS listeners and
// a signed roster installed through roster.Sign/Install, exactly as an operator
// enrols a key. Accepted envelopes must leave one readable inbox row, one
// processed receipt once the row is acknowledged, and move msgs_rx; every
// refusal must leave no readable row, no receipt, and msgs_rx where it was.
//
// Gap 2 (TestAmbiguousPrincipalIsAudited) is the one-identity-two-credentials
// case: an unenrolled human whose host key signs while the roster also lists
// that id as an agent with a pinned key. It must be refused as
// ambiguous_principal and the refusal must be visible in the audit trail with
// the peer, the key id and the reason.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/opview"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// principalRoster installs a seq-2 roster on both nodes with the human
// mark-test in it, optionally enrolled with a key of her own and optionally
// listed (with a pinned key) as an agent of node a. It returns the human's
// private key so a row can sign with the enrolled key.
func principalRoster(t *testing.T, a, b *wireNode, k *rotKeys, prev []byte, enrolled, pinnedAgent bool) ed25519.PrivateKey {
	t.Helper()
	humanPub, humanKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := a.rs.Current()
	if cur == nil {
		t.Fatal("no current roster")
	}
	nodes := append([]roster.Node(nil), cur.Nodes...)
	if pinnedAgent {
		for i := range nodes {
			if nodes[i].ID != a.cfg.NodeID {
				continue
			}
			nodes[i].Agents = append(append([]string(nil), nodes[i].Agents...), "mark-test")
			if nodes[i].AgentKeys == nil {
				nodes[i].AgentKeys = map[string]string{}
			}
			nodes[i].AgentKeys["mark-test"] = identity.SignKeyString(humanPub)
		}
	}
	human := roster.Human{ID: "mark-test"}
	if enrolled {
		human.SignKey = identity.SignKeyString(humanPub)
	}
	raw, err := roster.Sign(&roster.Roster{Nodes: nodes, Humans: []roster.Human{human}},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: k.cap}, {KeyID: roster.KeyMate, Key: k.mate}},
		prev, nil)
	if err != nil {
		t.Fatalf("sign principal roster: %v", err)
	}
	for _, n := range []*wireNode{a, b} {
		if ok, ierr := n.rs.Install(raw, nil); ierr != nil || !ok {
			t.Fatalf("%s: install principal roster: ok=%v err=%v", n.cfg.NodeID, ok, ierr)
		}
	}
	return humanKey
}

// principalSync posts one signed envelope from a to b through the real
// /v1/sync handler and returns the HTTP status and the answer the receiver
// committed.
func principalSync(t *testing.T, from, to *wireNode, raw []byte) (int, store.Answer) {
	t.Helper()
	req := exchange.Request{From: from.cfg.NodeID, To: to.cfg.NodeID, RosterSeq: to.rs.Seq(),
		Envelopes: []envelope.Wrapper{{Attempt: 1, Envelope: raw}},
		Acks:      []store.Answer{}}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	hdr, _ := auth.SignRequest(from.keys, http.MethodPost, "/v1/sync", body, to.cfg.NodeID)
	hr, err := http.NewRequest(http.MethodPost, "https://"+to.listen+"/v1/sync", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	hr.Header.Set(auth.HeaderName, hdr)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Do(hr)
	if err != nil {
		t.Fatalf("post /v1/sync: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, store.Answer{}
	}
	var out exchange.Response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("sync response: %v", err)
	}
	if len(out.Results) != 1 {
		t.Fatalf("sync response carried %d answers, want 1", len(out.Results))
	}
	return resp.StatusCode, out.Results[0]
}

// visibleRows is what an operator's inbox shows for one message id: the
// projection the CLI and the responder read, not the raw store.
func visibleRows(n *wireNode, msgID string) int {
	count := 0
	for _, r := range n.st.ListIn(opview.InboxFilter("", true, time.Now())) {
		if r.MsgID == msgID {
			count++
		}
	}
	return count
}

// receiptRows counts the receipt envelopes this node owes the sender for one
// message id.
func receiptRows(n *wireNode, msgID string) int {
	count := 0
	for range n.st.ListOut(func(o *store.OutRecord) bool {
		return o.IsReceipt && o.ReceiptFor == msgID
	}) {
		count++
	}
	return count
}

func peerMsgsRx(n *wireNode, peer string) int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := n.peers[peer]
	if !ok {
		return -1
	}
	return p.msgsRx
}

func TestHumanPrincipalSignatureMatrix(t *testing.T) {
	cases := []struct {
		name     string
		enrolled bool
		pinned   bool
		// signer picks the key: "host" is node a's host key, "human" the
		// human's own key, "other" node b's host key.
		signer string
		want   string // "" means accepted
	}{
		{"human-key-enrolled", true, false, "human", ""},
		{"host-key-enrolled", true, false, "host", "host_key_not_sufficient_for_human"},
		{"host-key-unenrolled", false, false, "host", ""},
		{"other-host-key-unenrolled", false, false, "other", "human_key_not_enrolled"},
		{"host-key-unenrolled-pinned-agent", false, true, "host", "ambiguous_principal"},
		{"human-key-unenrolled", false, false, "human", "human_key_not_enrolled"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b, k, prev := newWirePair(t)
			humanKey := principalRoster(t, a, b, k, prev, tc.enrolled, tc.pinned)
			var signKey ed25519.PrivateKey
			switch tc.signer {
			case "host":
				signKey = a.keys.Sign
			case "other":
				signKey = b.keys.Sign
			default:
				signKey = humanKey
			}
			e, raw := fakeSigned(t, a, b, "mark-test", signKey)

			status, ans := principalSync(t, a, b, raw)
			if status != http.StatusOK {
				t.Fatalf("sync door answered HTTP %d", status)
			}
			if ans.MsgID != e.MsgID {
				t.Fatalf("answer names %q, want %q", ans.MsgID, e.MsgID)
			}

			if tc.want == "" {
				if ans.Status != store.AnswerAccepted || ans.Reason != "" {
					t.Fatalf("accepted row answered %q %q, want accepted", ans.Status, ans.Reason)
				}
				if got := visibleRows(b, e.MsgID); got != 1 {
					t.Fatalf("accepted envelope left %d readable inbox rows, want 1", got)
				}
				row, ok := b.st.FindIn(e.MsgID)
				if !ok || row.FromAgent != "mark-test" {
					t.Fatalf("accepted row from_agent = %+v, want mark-test", row)
				}
				if _, ok := b.rosterHuman("mark-test"); !ok {
					t.Fatal("test setup: the human is not in the receiver's roster")
				}
				if got := peerMsgsRx(b, a.cfg.NodeID); got != 1 {
					t.Fatalf("msgs_rx = %d after an accepted envelope, want 1", got)
				}
				// Acceptance itself owes no receipt: the processed receipt is
				// the acknowledgment's, so a baseline taken here is zero and
				// ingress cannot pre-queue one behind the ack's back.
				if got := totalReceiptRows(b); got != 0 {
					t.Fatalf("accepted envelope queued %d receipts before ack, want 0", got)
				}
				// Acknowledge as the node's operator: the row must then owe the
				// sender one processed receipt, and only one, counted across the
				// whole queue so a receipt under another id still fails.
				door := startDoor(t, b)
				beforeReceipts := totalReceiptRows(b)
				code, body := door.do(t, http.MethodPost, "/local/v1/ack",
					map[string]any{"msg_id": e.MsgID})
				if code != http.StatusOK {
					t.Fatalf("ack of the accepted row: HTTP %d (%s)", code, body)
				}
				if got := totalReceiptRows(b); got != beforeReceipts+1 {
					t.Fatalf("receipt rows after ack = %d, want exactly 1", got-beforeReceipts)
				}
				rawReceipt := ""
				for _, o := range b.st.ListOut(func(o *store.OutRecord) bool {
					return o.IsReceipt && o.ReceiptFor == e.MsgID
				}) {
					rawReceipt = string(o.Envelope)
				}
				_, rc, err := envelope.VerifyReceipt([]byte(rawReceipt),
					b.keys.Sign.Public().(ed25519.PublicKey), b.cfg.NodeID, a.cfg.NodeID, a.keys.Enc)
				if err != nil {
					t.Fatalf("processed receipt does not verify: %v", err)
				}
				if rc.Stage != envelope.StageProcessed || rc.For != e.MsgID {
					t.Fatalf("receipt is stage %q for %q, want processed for %q", rc.Stage, rc.For, e.MsgID)
				}
				return
			}

			if ans.Status != store.AnswerRejected || ans.Reason != tc.want {
				t.Fatalf("answer = %q reason %q, want rejected %q", ans.Status, ans.Reason, tc.want)
			}
			if got := visibleRows(b, e.MsgID); got != 0 {
				t.Fatalf("refused envelope left %d readable inbox rows, want 0", got)
			}
			if row, ok := b.st.FindIn(e.MsgID); ok && !row.Rejected {
				t.Fatalf("the store holds an unreadable, non-rejected row for a refused envelope: %+v", row)
			}
			// Counts are queue-wide and store-wide: a receipt queued under
			// another id, or a row the projection hides, is still a row.
			if got := countNonRejectedRows(b); got != 0 {
				t.Fatalf("refused envelope left %d stored, non-rejected rows, want 0", got)
			}
			if got := totalReceiptRows(b); got != 0 {
				t.Fatalf("refused envelope queued %d receipts, want 0", got)
			}
			if got := peerMsgsRx(b, a.cfg.NodeID); got != 0 {
				t.Fatalf("msgs_rx moved to %d after a refusal, want 0", got)
			}
		})
	}
}

// TestAmbiguousPrincipalIsAudited pins gap 2: the refusal is observable, with
// the peer, the signing key id and the reason, in the audit trail the operator
// reads. A refusal an operator cannot find is indistinguishable from silence.
//
// "No row" means no readable row: a refused envelope persists a Rejected row on
// purpose - it is the dedupe/answer record, and deleting it would change
// redelivery semantics. The assertions below therefore require zero readable
// rows and no stored non-Rejected row, not zero bytes on disk.
func TestAmbiguousPrincipalIsAudited(t *testing.T) {
	a, b, k, prev := newWirePair(t)
	principalRoster(t, a, b, k, prev, false, true)
	e, raw := fakeSigned(t, a, b, "mark-test", a.keys.Sign)
	if e.KeyID != a.keys.KeyID() {
		t.Fatalf("test envelope signed by %s, want the host key", e.KeyID)
	}

	status, ans := principalSync(t, a, b, raw)
	if status != http.StatusOK {
		t.Fatalf("sync door answered HTTP %d", status)
	}
	if ans.Status != store.AnswerRejected || ans.Reason != "ambiguous_principal" {
		t.Fatalf("answer = %q reason %q, want rejected ambiguous_principal", ans.Status, ans.Reason)
	}
	if got := visibleRows(b, e.MsgID); got != 0 {
		t.Fatalf("the ambiguous envelope is readable in the inbox (%d rows)", got)
	}
	if row, ok := b.st.FindIn(e.MsgID); ok && !row.Rejected {
		t.Fatalf("the ambiguous envelope is stored as a deliverable row: %+v", row)
	}
	if got := countNonRejectedRows(b); got != 0 {
		t.Fatalf("the ambiguous envelope left %d stored, non-rejected rows, want 0", got)
	}
	if got := totalReceiptRows(b); got != 0 {
		t.Fatalf("the ambiguous envelope queued %d receipts, want 0", got)
	}
	if got := peerMsgsRx(b, a.cfg.NodeID); got != 0 {
		t.Fatalf("msgs_rx moved to %d after an ambiguous refusal, want 0", got)
	}

	rawAudit, err := os.ReadFile(filepath.Join(b.dir, "log", "audit.log"))
	if err != nil {
		t.Fatalf("audit log: %v", err)
	}
	var found map[string]any
	for _, line := range bytes.Split(rawAudit, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if ev["event"] == "rejected" && ev["reason"] == "ambiguous_principal" && ev["msg_id"] == e.MsgID {
			found = ev
		}
	}
	if found == nil {
		t.Fatalf("no audit record for the ambiguous_principal refusal:\n%s", rawAudit)
	}
	if found["peer"] != a.cfg.NodeID {
		t.Errorf("audit peer = %v, want %q", found["peer"], a.cfg.NodeID)
	}
	if found["key_id"] != e.KeyID {
		t.Errorf("audit key_id = %v, want the signing key id %q", found["key_id"], e.KeyID)
	}
}
