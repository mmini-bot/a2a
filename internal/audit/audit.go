// Package audit verifies, offline, the receiver-signed receipts that the
// sender stored verbatim in its outbox rows (SPEC 5, T1). It needs only the
// data directory: this node's keys, its roster history and its store.
package audit

import (
	"crypto/ed25519"
	"fmt"
	"sort"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// Row is the verification result for one sent message.
type Row struct {
	MsgID    string   `json:"msg_id"`
	Peer     string   `json:"peer"`
	State    string   `json:"state"`
	Attempts int      `json:"attempts"`
	Receipts int      `json:"receipts"`
	Verified int      `json:"verified"`
	Stages   []string `json:"stages"`
	Problems []string `json:"problems,omitempty"`
}

// Report is the whole result.
type Report struct {
	Node             string `json:"node"`
	Messages         int    `json:"messages"`
	ReceiptsVerified int    `json:"receipts_verified"`
	Failures         int    `json:"failures"`
	Rows             []Row  `json:"rows"`
	// RosterProblems lists roster versions, and files in the roster history,
	// the audit could not authenticate and so did not take receipt keys from.
	// A damaged history is reported here rather than failing the audit: the
	// rows are still checked against the keys that are authenticated, and a
	// receipt that needed a lost key shows up as a failed row.
	RosterProblems []string `json:"roster_problems,omitempty"`
}

// peerKeys returns every signing key a node has had in a roster version the
// store authenticated (signed by the pinned coordinator and chained to the
// current roster), and a line for each version or history file it could not
// use. The roster store is the only source: no file is read here.
func peerKeys(rs *roster.Store) (map[string][]ed25519.PublicKey, []string, error) {
	versions, problems, err := rs.VerifiedHistory()
	if err != nil {
		return nil, nil, err
	}
	keys := map[string][]ed25519.PublicKey{}
	for _, v := range versions {
		r, err := roster.Parse(v.Raw) // already authenticated by the store
		if err != nil {
			continue
		}
		for _, n := range r.Nodes {
			if k, err := identity.ParseSignKey(n.SignKey); err == nil {
				keys[n.ID] = append(keys[n.ID], k)
			}
		}
	}
	var notes []string
	for _, p := range problems {
		if p.Explained {
			notes = append(notes, "roster history (not a fault): "+p.Reason)
			continue
		}
		notes = append(notes, "roster history: "+p.Reason)
	}
	return keys, notes, nil
}

// Verify checks every outbox row's receipts and their consistency with its state.
func Verify(dataDir string) (*Report, error) {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return nil, err
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		return nil, err
	}
	// The key set is the one the node pinned, not the captain key alone: an
	// audit pins what the node pins, or it cannot read a v2 roster at all
	// (a v2 roster is signed by two keys, and one of them is the Mate's).
	kr, err := cfg.Keyring()
	if err != nil {
		return nil, err
	}
	if kr.Captain == nil {
		if coord, perr := identity.ParseSignKey(cfg.CoordinatorKey); perr == nil {
			kr.Captain = coord
		} else {
			return nil, perr
		}
	}
	// Roster versions are trusted only if the pinned keys signed them and
	// they chain to the current roster; the store decides which.
	rs, err := roster.OpenStore(dataDir, kr)
	if err != nil {
		return nil, err
	}
	pk, rosterProblems, err := peerKeys(rs)
	if err != nil {
		return nil, err
	}
	st, err := store.ReadOnly(dataDir)
	if err != nil {
		return nil, err
	}
	rep := &Report{Node: cfg.NodeID, RosterProblems: rosterProblems}
	present := map[string]bool{}
	for _, o := range st.ListOut(nil) {
		present[o.MsgID] = true
		if pe, err := envelope.Parse(o.Envelope); err == nil && envelope.IsProtectedKind(pe.Kind) {
			// A protected payload is withheld completely, not reported as a
			// message; a row with missing or mismatched ordinary bytes is
			// still reported below.
			continue
		}
		e := envelope.ParseOrdinaryStored(o.Envelope, o.Kind)
		if e == nil {
			pe, perr := envelope.Parse(o.Envelope)
			// A legacy receipt (kind matches its label but carries no modern
			// binding) is a real receipt row, not a disagreement.
			if perr == nil && pe.Kind == o.Kind && pe.Kind == envelope.KindReceipt {
				continue
			}
			// A row whose envelope cannot be read or disagrees with its label
			// is still reported: dropping it would hide a planted or damaged
			// outbox row.
			problem := "stored envelope does not match the stored kind"
			if perr != nil {
				problem = "stored envelope is missing or cannot be read"
			}
			rep.Failures++
			rep.Rows = append(rep.Rows, Row{MsgID: o.MsgID, Peer: o.Peer, State: string(o.State), Attempts: o.Attempts, Receipts: len(o.Receipts), Stages: []string{},
				Problems: []string{problem}})
			continue
		}
		if e.Kind == envelope.KindReceipt {
			continue
		}
		row := Row{MsgID: o.MsgID, Peer: o.Peer, State: string(o.State), Attempts: o.Attempts, Receipts: len(o.Receipts), Stages: []string{}}
		have := map[string]string{}
		for i, raw := range o.Receipts {
			var rc *envelope.Receipt
			var lastErr error
			for _, k := range pk[o.Peer] {
				var e *envelope.Envelope
				e, rc, lastErr = envelope.VerifyReceipt(raw, k, o.Peer, cfg.NodeID, keys.Enc)
				if lastErr == nil && e.KeyID == identity.Fingerprint(k) {
					break
				}
				rc = nil
			}
			if rc == nil {
				row.Problems = append(row.Problems, fmt.Sprintf("receipt %d: %v", i, lastErr))
				continue
			}
			if rc.For != o.MsgID {
				row.Problems = append(row.Problems, fmt.Sprintf("receipt %d is for %s", i, rc.For))
				continue
			}
			row.Verified++
			row.Stages = append(row.Stages, rc.Stage)
			have[rc.Stage] = rc.Outcome
		}
		need := map[envelope.SenderState][]string{
			envelope.Accepted:      {"accepted"},
			envelope.BlobWaiting:   {"accepted"},
			envelope.Processed:     {"accepted", "processed"},
			envelope.Done:          {"accepted", "outcome"},
			envelope.FailedOutcome: {"accepted", "outcome"},
			envelope.Unprocessed:   {"accepted"},
		}
		for _, s := range need[o.State] {
			if _, ok := have[s]; !ok {
				row.Problems = append(row.Problems, fmt.Sprintf("state %s without a verified %s receipt", o.State, s))
			}
		}
		if o.State == envelope.Done && have["outcome"] != "done" {
			row.Problems = append(row.Problems, "state DONE but outcome receipt says "+have["outcome"])
		}
		sort.Strings(row.Stages)
		rep.Messages++
		rep.ReceiptsVerified += row.Verified
		if len(row.Problems) > 0 {
			rep.Failures++
		}
		rep.Rows = append(rep.Rows, row)
	}
	// A row the store no longer holds is reported, not skipped: the audit log
	// records an enqueue for every outbox row, and PutOut writes that line
	// after the file is in place, so an enqueue without a row is a row that
	// vanished (a bad restore, a deletion, a state file the store could not
	// read). It is a failure: the sender can no longer show what it sent.
	if enq, err := store.EnqueuedIDs(dataDir); err == nil {
		for _, id := range enq {
			if present[id] {
				continue
			}
			rep.Failures++
			rep.Rows = append(rep.Rows, Row{MsgID: id, Problems: []string{
				"enqueued in the audit log but no outbox row exists"}})
		}
	}
	return rep, nil
}
