package acceptance

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// pinnedClient speaks TLS to one peer the way the daemon's client does: no CA,
// the certificate must match the SPKI pin the roster gives for that peer, and
// redirects are never followed.
func pinnedClient(pin string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true, // the pin below is the check, as in the daemon
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || identity.SPKIHash(cs.PeerCertificates[0]) != pin {
					return errors.New("TLS SPKI does not match the roster pin")
				}
				return nil
			},
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// postSigned sends body to base+path with the given A2A-Auth header and
// returns the status and the response body.
func postSigned(t *testing.T, c *http.Client, base, path, header string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(base, "/")+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(auth.HeaderName, header)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	return resp.StatusCode, strings.TrimSpace(string(rb))
}

// nonceOnDisk reports whether the receiver's data directory holds a nonce
// record for (node, nonce). It reads the records themselves, not a log line,
// and does not depend on how the files are named.
func nonceOnDisk(t *testing.T, dataDir, node, nonce string) bool {
	t.Helper()
	dir := filepath.Join(dataDir, "state", "nonces")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading %s: %v", dir, err)
	}
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".tmp-") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var rec struct{ Node, Nonce string }
		if json.Unmarshal(b, &rec) == nil && rec.Node == node && rec.Nonce == nonce {
			return true
		}
	}
	return false
}

// waitListening waits until something accepts TCP connections on addr.
func waitListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("nothing listens on %s 10 s after the restart", addr)
}

// T10 Replay after restart: a request captured off the wire and sent again
// after the receiver restarts is refused as a replay, while its timestamp is
// still inside the 15-minute window. The request is signed as a, exactly as a's
// daemon signs one, and sent to b's listener over TLS pinned to b's roster
// entry, so it goes through b's real authentication path.
func TestT10ReplayRefusedAfterRestart(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	b.WaitReady()
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("receiver refusals (b):\n  %s", strings.Join(b.B.LogLines("unauthenticated peer request"), "\n  "))
			t.Logf("receiver log around the sends (b):\n%s", b.B.LogTail(30))
		}
	})

	keys, err := identity.Load(b.A.Dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(b.A.Dir)
	if err != nil {
		t.Fatal(err)
	}
	// The key set the node pinned, not the captain key alone: the bench's
	// roster is v2 and a v2 roster is signed by two of the three keys.
	kr, err := cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(b.A.Dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := rs.Current()
	rn, ok := cur.Lookup("b")
	if !ok || len(rn.Listen) == 0 {
		t.Fatalf("a's roster has no listen address for b: %+v", rn)
	}
	base, client := rn.Listen[0], pinnedClient(rn.TLSSPKI)
	const path = "/v1/probe"
	body := []byte{}
	header, nonce := auth.SignRequest(keys, http.MethodPost, path, body, "b")

	// 1. The first send is accepted.
	status, text := postSigned(t, client, base, path, header, body)
	if status != http.StatusOK || !strings.Contains(text, `"node":"b"`) {
		t.Fatalf("1: the first send was answered %d: %s; want 200 with b's probe answer", status, text)
	}

	// 2. The nonce is on disk now, so a restart will know about it.
	if !nonceOnDisk(t, b.B.Dir, "a", nonce) {
		t.Fatalf("2: after b accepted the request, no nonce record for it is in %s",
			filepath.Join(b.B.Dir, "state", "nonces"))
	}

	// 3. Restart b; the identical request is refused as a replay.
	b.B.KillDaemon()
	b.B.StartDaemon()
	waitListening(t, b.B.Listen)
	status, text = postSigned(t, client, base, path, header, body)
	if status < 400 || status >= 500 {
		t.Errorf("3: after the restart the identical request was answered %d: %s; want a client error", status, text)
	}
	if !strings.Contains(text, "replayed") {
		t.Errorf("3: the refusal does not name the replay rule: %d %s", status, text)
	}

	// 4. A fresh request, with a new nonce, is still accepted.
	fresh, _ := auth.SignRequest(keys, http.MethodPost, path, body, "b")
	if status, text = postSigned(t, client, base, path, fresh, body); status != http.StatusOK {
		t.Errorf("4: a fresh request after the restart was answered %d: %s; want 200", status, text)
	}
	if !t.Failed() {
		t.Logf("T10 PASS: first send 200, nonce on disk, identical request after restart refused (%s), fresh request 200", text)
	}
}

// auditReport is the part of `a2a audit verify --json` T11 reads.
type auditReport struct {
	ReceiptsVerified int      `json:"receipts_verified"`
	Failures         int      `json:"failures"`
	RosterProblems   []string `json:"roster_problems"`
	Rows             []struct {
		MsgID    string   `json:"msg_id"`
		Verified int      `json:"verified"`
		Problems []string `json:"problems"`
	} `json:"rows"`
}

// runAudit returns the two streams apart. With --json, stdout is the data
// stream and the only thing a consumer may parse; notes (which instance was
// resolved, whether the daemon or the files answered) are on stderr and are
// kept out of the parse (batch twenty-six, item 1).
func runAudit(t *testing.T, h *Host, js bool) (string, string, int) {
	t.Helper()
	args := []string{"audit", "verify"}
	if js {
		args = append(args, "--json")
	}
	return h.Run(args...)
}

// T11 Audit and an unauthenticated roster history: a roster file planted in
// a's history, well formed but signed by a key that is not the pinned
// coordinator, is not a source of receipt keys. The audit still checks every
// row and passes the honest receipts, and it says plainly which history file
// it would not take keys from; once the file is gone, it says nothing.
func TestT11AuditRefusesUnauthenticatedHistory(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	b.WaitReady()
	id := send(t, b.A, "--text", "for the audit")
	b.A.WaitState(id, 10*time.Second, "ACCEPTED", "PROCESSED", "DONE")
	if _, se, code := b.B.Run("complete", id, "--outcome", "done", "--text", "ok"); code != 0 {
		t.Fatalf("complete: %s", se)
	}
	b.A.WaitState(id, 15*time.Second, "DONE")
	// Offline, as an auditor works: both daemons stopped, only a's data directory.
	b.A.KillDaemon()
	b.B.KillDaemon()

	// The rogue version: the next seq after a's current roster, chained to it,
	// with b given an attacker's signing key, and signed by a key that is not
	// the pinned coordinator. Written straight into the history directory.
	cfg, err := config.Load(b.A.Dir)
	if err != nil {
		t.Fatal(err)
	}
	// The key set the node pinned, not the captain key alone: the bench's
	// roster is v2 and a v2 roster is signed by two of the three keys.
	kr, err := cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(b.A.Dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	cur, curRaw := rs.Current()
	attacker, err := identity.Init(t.TempDir(), "b")
	if err != nil {
		t.Fatal(err)
	}
	var nodes []roster.Node
	for _, n := range cur.Nodes {
		if n.ID == "b" {
			n.SignKey = attacker.Public().SignKey
		}
		nodes = append(nodes, n)
	}
	_, rogueKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rogue, err := roster.SignV1(&roster.Roster{Nodes: nodes}, rogueKey, curRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	rogueSeq := cur.Seq + 1
	planted := filepath.Join(b.A.Dir, "roster", "history", fmt.Sprintf("%06d.json", rogueSeq))
	if err := os.WriteFile(planted, rogue, 0o644); err != nil {
		t.Fatal(err)
	}
	seqMention := fmt.Sprintf("(seq %d)", rogueSeq)

	// 1. The audit still passes and the honest receipts still verify.
	out, errs, code := runAudit(t, b.A, true)
	var rep auditReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("audit verify --json gave unreadable output (exit %d): %v\nstdout:\n%s\nstderr:\n%s", code, err, out, errs)
	}
	verifiedFor := func(r auditReport) int {
		for _, row := range r.Rows {
			if row.MsgID == id && len(row.Problems) == 0 {
				return row.Verified
			}
		}
		return -1
	}
	if code != 0 || rep.Failures != 0 || verifiedFor(rep) != 3 {
		t.Errorf("1: with the planted file the audit exited %d with %d failure(s) and %d verified receipt(s) for %s; want 0, 0 and 3\n%s",
			code, rep.Failures, verifiedFor(rep), id, out)
	}

	// 2. The report names the planted version and says it was not used.
	named := false
	for _, p := range rep.RosterProblems {
		if strings.Contains(p, seqMention) && strings.Contains(p, "not used") {
			named = true
		}
	}
	if !named {
		t.Errorf("2: roster_problems does not name the planted %s as not used: %v", seqMention, rep.RosterProblems)
	}

	// 3. The plain-text run prints a ROSTER line for it.
	text, errs, code := runAudit(t, b.A, false)
	if code != 0 {
		t.Errorf("3: the plain-text audit exited %d:\n%s\n%s", code, text, errs)
	}
	rosterLine := false
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "ROSTER ") && strings.Contains(l, seqMention) {
			rosterLine = true
		}
	}
	if !rosterLine {
		t.Errorf("3: the plain-text audit has no ROSTER line for the planted %s:\n%s", seqMention, text)
	}

	// 4. The planted key is not used: a receipt signed with it, as if from b,
	// is put in an outbox row of a's and must not verify, while the honest row
	// still does. The receipt is built exactly as b's daemon builds one
	// (daemon.makeReceipt), sealed to a's roster encryption key and carrying
	// the attacker's key ID, so the key is the only thing wrong with it.
	keysA, err := identity.Load(b.A.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var aEncKey string
	for _, n := range cur.Nodes {
		if n.ID == cfg.NodeID {
			aEncKey = n.EncKey
		}
	}
	aEnc, err := identity.ParseEncKey(aEncKey)
	if err != nil {
		t.Fatalf("a's encryption key from the roster: %v", err)
	}
	forgedID := ids.UUIDv7()
	plain, _ := json.Marshal(envelope.Receipt{For: forgedID, Stage: "accepted", At: ids.Now()})
	sealed, err := envelope.Seal(plain, "application/json", aEnc, identity.Fingerprint(aEnc.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	forged, err := envelope.Sign(&envelope.Envelope{V: envelope.Version, MsgID: ids.UUIDv7(), From: "b", To: cfg.NodeID,
		Kind: envelope.KindReceipt, CreatedAt: ids.Now(), Deadline: ids.Format(time.Now().Add(24 * time.Hour)),
		RosterSeq: rogueSeq, Payload: sealed, PayloadHash: envelope.PayloadHash(plain), KeyID: attacker.KeyID()},
		attacker.Sign)
	if err != nil {
		t.Fatal(err)
	}
	// Precondition: the forgery is a good receipt under the planted key, so an
	// audit that took keys from the planted file would pass it.
	if _, rc, err := envelope.VerifyReceipt(forged, attacker.Sign.Public().(ed25519.PublicKey), "b", cfg.NodeID, keysA.Enc); err != nil || rc.For != forgedID {
		t.Fatalf("4: the forged receipt does not verify even under the attacker's key, so it proves nothing: %v", err)
	}
	// The row is planted as a file, not through store.PutOut, so no enqueue
	// line is written for it: this is a receipt fixture, not a message the
	// node ever sent, and step 5 removes it and expects no trace.
	forgedRow := filepath.Join(b.A.Dir, "state", "outbox", forgedID+".json")
	rowRaw, err := json.MarshalIndent(&store.OutRecord{MsgID: forgedID, Peer: "b", Kind: envelope.KindText,
		PayloadHash: envelope.PayloadHash([]byte("forged")), CreatedAt: ids.Now(),
		Deadline: time.Now().Add(24 * time.Hour), State: envelope.Accepted,
		Receipts: []json.RawMessage{forged}, ReceiptStages: []string{"accepted"}}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(forgedRow, append(rowRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(forgedRow); err != nil {
		t.Fatalf("4: the forged row is not where the store keeps outbox rows: %v", err)
	}
	// A failing audit also writes a summary to stderr, so read the report
	// from stdout alone here.
	out, se, code := b.A.Run("audit", "verify", "--json")
	var forgedRep auditReport
	if err := json.Unmarshal([]byte(out), &forgedRep); err != nil {
		t.Fatalf("audit verify --json gave unreadable output (exit %d): %v\n%s\nstderr: %s", code, err, out, se)
	}
	forgedVerified, forgedProblems := -1, []string(nil)
	for _, row := range forgedRep.Rows {
		if row.MsgID == forgedID {
			forgedVerified, forgedProblems = row.Verified, row.Problems
		}
	}
	if forgedVerified != 0 || len(forgedProblems) == 0 {
		t.Errorf("4: the row holding a receipt signed with the planted key has %d verified receipt(s) and problems %v; want 0 and a problem\n%s",
			forgedVerified, forgedProblems, out)
	}
	if verifiedFor(forgedRep) != 3 || forgedRep.Failures != 1 || code == 0 {
		t.Errorf("4: with the forged row the audit exited %d with %d failure(s) and %d verified receipt(s) for the honest %s; want non-zero, exactly 1 and 3\n%s",
			code, forgedRep.Failures, verifiedFor(forgedRep), id, out)
	}
	if err := os.Remove(forgedRow); err != nil {
		t.Fatal(err)
	}

	// 5. Without the planted file the report is silent about the history and
	// the receipts still verify: the warning was about that file.
	if err := os.Remove(planted); err != nil {
		t.Fatal(err)
	}
	out, errs, code = runAudit(t, b.A, true)
	var clean auditReport
	if err := json.Unmarshal([]byte(out), &clean); err != nil {
		t.Fatalf("audit verify --json gave unreadable output (exit %d): %v\nstdout:\n%s\nstderr:\n%s", code, err, out, errs)
	}
	if code != 0 || len(clean.RosterProblems) != 0 || verifiedFor(clean) != 3 {
		t.Errorf("5: without the planted file the audit exited %d, reported roster problems %v and %d verified receipt(s); want 0, none and 3",
			code, clean.RosterProblems, verifiedFor(clean))
	}
	if !t.Failed() {
		t.Logf("T11 PASS: planted %s reported (%q), honest receipts still verified; a receipt signed with the planted key was refused (%q); report silent once the file was removed",
			seqMention, rep.RosterProblems, forgedProblems)
	}
}
