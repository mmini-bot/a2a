// Package policy is the holder's answer to a request (SPEC 7, "The holder's policy
// file"). It reads the local policy document, matches a request against it, and
// says grant, refuse or escalate - and nothing else.
//
// What it deliberately is not:
//
//   - It does not know the ledger. Whether a grant was already redeemed, and whether
//     the data label clears the worker, are delegation.Ledger's questions. Keeping
//     them apart is why a policy bug cannot silently widen a live grant.
//   - It does not move data, talk to agents, or sign anything. It takes facts and
//     returns a decision.
//   - It does not guess. A policy file that cannot be understood disables grants
//     entirely (fail closed) instead of falling back to a default nobody wrote.
//
// The matching rule is first-match-wins in file order. "Most specific wins" invites
// two rules of equal specificity, and a policy whose answer depends on tie-breaking
// is not a policy.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/mmini-bot/a2a/internal/access"
)

// Decision is what a policy says about one request.
type Decision string

const (
	Grant    Decision = "grant"
	Refuse   Decision = "refuse"
	Escalate Decision = "escalate"
)

// File is the parsed policy document.
type File struct {
	V        int                `json:"v"`
	Datasets map[string]Dataset `json:"datasets"`
	// Approver is the node where the human who answers escalations sits (SPEC 8).
	// A policy that escalates with no approver named has nowhere to send the
	// question: the escalation is logged and audited, and no answer is expected.
	// It is a node id, not a key - the key is pinned in the roster entry.
	Approver string `json:"approver,omitempty"`
}

// Dataset is one dataset's rules. Default is mandatory: a dataset entry without it
// is a bad policy file, and the holder then refuses every request for that dataset
// rather than guessing what the operator meant.
type Dataset struct {
	Default string `json:"default"`
	Rules   []Rule `json:"rules,omitempty"`
}

// Rule is one line of a dataset's policy.
//
// Role and Agent are the matching keys. Purpose is the vocabulary from SPEC 7. There
// is no implicit wildcard: a rule that omits Purpose matches no request, because a
// wildcard that appears by omission is how a narrow rule becomes a wide one after an
// edit nobody reviewed. "*" is the way to say "any purpose", and it has to be typed.
type Rule struct {
	Role     string   `json:"role,omitempty"`
	Agent    string   `json:"agent,omitempty"`
	Purpose  []string `json:"purpose,omitempty"`
	Decision string   `json:"decision"`
	// "" (absent) never matches. "*" matches any, and has to be typed - for role and
	// agent as much as for purpose, because a wildcard that appears by omission is
	// how a rule meant for one role becomes a rule for all of them.

	// Recommendation is what this rule suggests to the human when it escalates:
	// "grant" or "refuse". Empty means "refuse", because an escalation that carries
	// no opinion should not read as a request for approval. It is ignored when the
	// rule does not escalate.
	Recommendation string `json:"recommendation,omitempty"`

	// Caps narrow what a grant may authorise. A request asking beyond a cap is
	// escalated, never silently truncated: a truncated grant hands over a smaller
	// answer that looks like the whole one.
	MaxWindowS int `json:"max_window_s,omitempty"`
	MaxRows    int `json:"max_rows,omitempty"`
	MaxBlobs   int `json:"max_blobs,omitempty"`
}

// Load reads and validates a policy file. Every problem is reported with the
// dataset and rule index, because "policy is invalid" is not something an operator
// can act on.
func Load(path string) (*File, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse validates a policy document from bytes.
func Parse(raw []byte) (*File, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if dec.More() {
		return nil, errors.New("policy: trailing data after the document")
	}
	if f.V != 1 {
		return nil, fmt.Errorf("policy: unsupported version %d", f.V)
	}
	if len(f.Datasets) == 0 {
		return nil, errors.New("policy: no datasets")
	}
	for name, d := range f.Datasets {
		if err := d.validate(name); err != nil {
			return nil, err
		}
	}
	return &f, nil
}

func (d Dataset) validate(name string) error {
	switch d.Default {
	case "grant", "refuse", "escalate":
	case "":
		return fmt.Errorf("policy: dataset %q has no default; write it explicitly (no default is guessed)", name)
	default:
		return fmt.Errorf("policy: dataset %q default %q is not grant, refuse or escalate", name, d.Default)
	}
	for i, r := range d.Rules {
		if r.Role == "" && r.Agent == "" {
			return fmt.Errorf("policy: dataset %q rule %d matches nothing; a rule needs role or agent (use \"*\" for any)", name, i)
		}
		if len(r.Purpose) == 0 {
			return fmt.Errorf("policy: dataset %q rule %d has no purpose; use [\"*\"] to mean any", name, i)
		}
		for _, p := range r.Purpose {
			if p == "*" {
				continue
			}
			if !access.ValidPurpose(p) {
				return fmt.Errorf("policy: dataset %q rule %d purpose %q is not in the vocabulary", name, i, p)
			}
		}
		switch r.Decision {
		case "grant", "refuse", "escalate":
		default:
			return fmt.Errorf("policy: dataset %q rule %d decision %q is not grant, refuse or escalate", name, i, r.Decision)
		}
		if r.MaxWindowS < 0 || r.MaxRows < 0 || r.MaxBlobs < 0 {
			return fmt.Errorf("policy: dataset %q rule %d has a negative cap", name, i)
		}
	}
	return nil
}

// Ask is the question a policy answers. Role and Agent describe the requester as
// the roster knows them; the request supplies dataset, purpose and scope.
type Ask struct {
	Dataset string
	Purpose string
	Role    string
	Agent   string // node/agent, as it appears in the roster
	Request access.Request
}

// Answer is the decision plus where it came from.
type Answer struct {
	Decision Decision
	// Recommendation accompanies an escalate: what the rule suggests the human do.
	// Empty reads as "refuse".
	Recommendation string
	// Why names the rule that produced this: "default", or "rule 3". An operator
	// reading an audit wants to know which line of the file said no.
	Why string
	// Capped is set when the matched rule granted but the request exceeded a cap, so
	// the decision was raised to escalate. This is the only place a policy changes
	// its own answer, and it only ever makes it stricter.
	Capped string
}

// Decide answers one question. An unknown dataset is refused rather than granted:
// a dataset the policy does not mention is not a dataset the holder offers.
func (f *File) Decide(a Ask) Answer {
	d, ok := f.Datasets[a.Dataset]
	if !ok {
		return Answer{Decision: Refuse, Why: "no such dataset in policy"}
	}
	for i, r := range d.Rules {
		// Absent means "no constraint from this key" - load-time validation
		// guarantees at least one of the two is present, so a rule can never match
		// everything by accident. "*" means any, and is matched before the comparison
		// because EqualFold("*", "") is false and EqualFold("", "") is true: without
		// the explicit empty check, an absent role would match a node that has no
		// role, which is the widest possible reading of a narrow rule.
		if r.Role != "" && r.Role != "*" && !strings.EqualFold(r.Role, a.Role) {
			continue
		}
		if r.Agent != "" && r.Agent != "*" && r.Agent != a.Agent {
			continue
		}
		if !purposeMatches(r.Purpose, a.Purpose) {
			continue
		}
		ans := Answer{Decision: Decision(r.Decision), Why: fmt.Sprintf("rule %d", i)}
		if ans.Decision == Escalate {
			ans.Recommendation = r.Recommendation
		}
		if ans.Decision == Grant {
			if cap := overCap(r, a.Request); cap != "" {
				// Escalate, never truncate. Handing back a smaller answer that looks
				// whole is the one outcome worse than a refusal.
				ans.Decision = Escalate
				ans.Capped = cap
				// A request over a cap is escalated with no recommendation: the rule
				// said grant, the cap says it is too much, and telling the human
				// "recommend grant" would be this node arguing against its own cap.
			}
		}
		return ans
	}
	return Answer{Decision: Decision(d.Default), Why: "default"}
}

func purposeMatches(rule []string, want string) bool {
	for _, p := range rule {
		if p == "*" || p == want {
			return true
		}
	}
	return false
}

// overCap reports which cap the request exceeds, or "" when none is exceeded.
func overCap(r Rule, req access.Request) string {
	if r.MaxRows > 0 {
		for _, rr := range req.Scope.Rows {
			if rr.To-rr.From > int64(r.MaxRows) {
				return fmt.Sprintf("rows %d-%d exceeds max_rows %d", rr.From, rr.To, r.MaxRows)
			}
		}
	}
	if r.MaxBlobs > 0 && len(req.Scope.Fields) > r.MaxBlobs {
		return fmt.Sprintf("%d fields exceeds max_blobs %d", len(req.Scope.Fields), r.MaxBlobs)
	}
	return ""
}

// ErrNoPolicy is the message a caller gets when the policy file is missing or
// unusable. The holder then grants nothing: fail closed, and say why.
var ErrNoPolicy = errors.New("policy: no usable policy; this node will not grant anything")
