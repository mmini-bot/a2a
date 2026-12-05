package daemon

// Batch nineteen, part A: the daemon's door to the delegation ledger.
//
// Before this the accounting existed as a library that only its tests called.
// An authorisation could not be recorded on a real node, so "an authorisation
// carries one transit" and "the roster it was issued under" were rules with no
// live path to break. Three endpoints are that path, and they are what the
// loopback tests drive:
//
//	POST /local/v1/delegation/grant    record a Keeper authorisation
//	POST /local/v1/delegation/record   record the one transit it carries
//	GET  /local/v1/delegation/ledger   is the ledger's order intact
//
// A refusal keeps its reason code: the answer is 409 with the ledger's own
// words, because "this authorisation was already used" is an answer about the
// node's state, not a malformed request.

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/mmini-bot/a2a/internal/delegation"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
)

// keeperRole is the roster role that designates the Keeper. The A2A roster has
// no dedicated keeper field (SPEC 2 puts the Keeper in the cluster roster's
// role), so this is the mapping, and it is one string in one place.
const keeperRole = "keeper"

// rosterFactsAt is delegation.RosterFacts over the roster store's history: a
// sequence the store does not hold was never installed here, which is not the
// same as a roster with no members.
type rosterFactsAt struct{ rs *roster.Store }

func (f rosterFactsAt) CurrentSeq() uint64 {
	if f.rs == nil {
		return 0
	}
	return f.rs.Seq()
}

// at loads the roster this node installed as seq.
func (f rosterFactsAt) at(seq uint64) (roster.Roster, bool) {
	if f.rs == nil || seq == 0 {
		return roster.Roster{}, false
	}
	raw, err := f.rs.Get(seq)
	if err != nil {
		return roster.Roster{}, false
	}
	var r roster.Roster
	if err := json.Unmarshal(raw, &r); err != nil {
		return roster.Roster{}, false
	}
	return r, true
}

func (f rosterFactsAt) MemberAt(seq uint64, node string) (member, known bool) {
	r, ok := f.at(seq)
	if !ok {
		return false, false
	}
	if _, ok := r.Lookup(node); ok {
		return true, true
	}
	return false, true
}

// KeeperAt answers who held Keeper authority under seq, from the roster this
// node installed as that sequence - never from a caller (batch twenty, item 4).
func (f rosterFactsAt) KeeperAt(seq uint64) (string, bool) {
	r, ok := f.at(seq)
	if !ok {
		return "", false
	}
	for _, n := range r.Nodes {
		if strings.EqualFold(strings.TrimSpace(n.Role), keeperRole) {
			return n.ID, true
		}
	}
	return "", true // a sequence this node held, designating no Keeper
}

// KeyAt is the key seq pinned for node, so an authorisation is verified against
// the authority its own sequence recorded.
func (f rosterFactsAt) KeyAt(seq uint64, node string) (ed25519.PublicKey, bool) {
	r, ok := f.at(seq)
	if !ok {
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
}

// delegationErr turns a ledger refusal into a local API answer, keeping the
// reason code the audit line carries.
func delegationErr(err error) error {
	var r *delegation.ErrRefused
	if errors.As(err, &r) {
		return &localapi.Error{Code: localapi.CodeConflict, Message: err.Error()}
	}
	return apiErr(localapi.CodeInternal, "%v", err)
}

// apiGrant is POST /local/v1/delegation/grant.
//
// The Keeper is resolved from the roster sequence the grant names; a "keeper"
// field in the request is only a claim, and a claim that disagrees with the
// roster is refused rather than trusted (batch twenty, item 4).
func (n *Node) apiGrant(r *http.Request) (any, error) {
	var req localapi.GrantRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if n.delegations == nil {
		return nil, apiErr(localapi.CodeInternal, "this node has no delegation ledger")
	}
	if len(req.Grant) == 0 {
		return nil, apiErr(localapi.CodeBadRequest, "grant is empty")
	}
	if req.Keeper != "" {
		var g delegation.Grant
		if err := json.Unmarshal(req.Grant, &g); err != nil {
			return nil, apiErr(localapi.CodeBadRequest, "grant: %v", err)
		}
		if g.Keeper != req.Keeper {
			return nil, apiErr(localapi.CodeBadRequest,
				"the request names %q as Keeper and the grant names %q", req.Keeper, g.Keeper)
		}
	}
	id, err := n.delegations.AddGrant(req.Grant)
	if err != nil {
		return nil, delegationErr(err)
	}
	entries, tip := n.delegations.Journal().Position()
	n.log.Info("keeper authorisation recorded", "grant", id, "ledger_entries", entries)
	return &localapi.GrantResponse{Grant: id, LedgerEntries: entries, LedgerTip: tip}, nil
}

// apiRecord is POST /local/v1/delegation/record. Only the delegator's own node
// records its record: the signature is the delegator's, and a node that
// recorded somebody else's hop would be keeping a fact it cannot vouch for.
//
// The label and the worker's clearance travel with the request as corroboration
// only: the record names both inside its signature, so a request that disagrees
// with the signed document is refused (batch twenty, item 5).
func (n *Node) apiRecord(r *http.Request) (any, error) {
	var req localapi.RecordRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if n.delegations == nil {
		return nil, apiErr(localapi.CodeInternal, "this node has no delegation ledger")
	}
	if len(req.Record) == 0 {
		return nil, apiErr(localapi.CodeBadRequest, "record is empty")
	}
	var rec delegation.Record
	if err := json.Unmarshal(req.Record, &rec); err != nil {
		return nil, apiErr(localapi.CodeBadRequest, "record: %v", err)
	}
	if rec.Delegator != n.cfg.NodeID {
		return nil, apiErr(localapi.CodeConflict,
			"this node is %q and the record is signed by %q: a hop is recorded by its own delegator's node", n.cfg.NodeID, rec.Delegator)
	}
	id, err := n.delegations.Delegate(req.Record, req.DataLabel, req.WorkerClearance)
	if err != nil {
		return nil, delegationErr(err)
	}
	entries, tip := n.delegations.Journal().Position()
	n.log.Info("delegation transit recorded", "record", id, "grant", rec.Grant, "worker", rec.Worker, "ledger_entries", entries)
	return &localapi.RecordResponse{Record: id, LedgerEntries: entries, LedgerTip: tip}, nil
}

// apiLedger is GET /local/v1/delegation/ledger: the operator's question about
// the ledger's order, answered by the process that holds it.
func (n *Node) apiLedger(r *http.Request) (any, error) {
	if err := operatorOnly(r, "a2a delegation ledger"); err != nil {
		return nil, err
	}
	rep, err := delegation.InspectJournal(filepath.Join(n.dataDir, "state", "delegation"))
	if err != nil {
		return nil, apiErr(localapi.CodeInternal, "%v", err)
	}
	if !rep.Intact {
		n.log.Warn("the delegation ledger does not verify", "problem", rep.Problem)
	}
	if len(rep.Uncommitted) > 0 {
		// Stray documents are named every time the operator asks, because a
		// file that was never committed is exactly the thing somebody would
		// rather nobody noticed (batch twenty, item 1).
		n.log.Warn("the delegation ledger holds documents the journal does not name; they confer no authority",
			"documents", strings.Join(rep.Uncommitted, ","))
	}
	return rep, nil
}

// ledgerSentence is the one line `a2a delegation ledger` prints for a report.
func ledgerSentence(rep *delegation.JournalReport) string { return rep.Sentence() }
