// Package delegationcheck implements the read-only Stage 4.1 slice 6 operator
// views: offline check (section 9.5 categories), live readiness predicates
// (section 9.2), and the node summary shared with the local API.
package delegationcheck

import (
	"crypto/ed25519"
	"errors"
	"sort"
	"strings"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
)

const ReportVersion = 1

// Phase names reported in the first_phase and per-entry phase fields.
const (
	PhaseP1 = "P1"
	PhaseP2 = "P2"
	PhaseP3 = "P3"
	PhaseP4 = "P4"
	PhaseP5 = "P5"
)

// RecoveryPending describes one store whose journal or checkpoint needs a
// recovery phase action.
type RecoveryPending struct {
	Store            string        `json:"store"`
	Phase            string        `json:"phase"`
	Detail           string        `json:"detail,omitempty"`
	CheckpointSeq    uint64        `json:"checkpoint_seq,omitempty"`
	CheckpointDigest string        `json:"checkpoint_digest,omitempty"`
	HeadSeq          uint64        `json:"head_seq,omitempty"`
	HeadDigest       string        `json:"head_digest,omitempty"`
	PendingEventID   string        `json:"pending_event_id,omitempty"`
	Journals         []JournalInfo `json:"journals,omitempty"`
}

// JournalInfo reports one admission journal's head and checkpoint digests.
type JournalInfo struct {
	Name             string `json:"name"`
	CheckpointSeq    uint64 `json:"checkpoint_seq,omitempty"`
	CheckpointDigest string `json:"checkpoint_digest,omitempty"`
	HeadSeq          uint64 `json:"head_seq,omitempty"`
	HeadDigest       string `json:"head_digest,omitempty"`
	NeedsRecovery    bool   `json:"needs_recovery,omitempty"`
}

// AdminPending describes one node-signed pending record present under
// protected/admin-pending.
type AdminPending struct {
	EventID     string `json:"event_id"`
	LocatorType string `json:"locator_type"`
	Kind        string `json:"kind,omitempty"`
	Store       string `json:"store,omitempty"`
	Sequence    int64  `json:"sequence,omitempty"`
	Phase       string `json:"phase"`
	Digest      string `json:"digest"`
}

// ExpectedBeforeStart describes pending state a normal start would apply,
// promote, complete or discard before serving (manifest .next and pending
// lifecycle transitions).
type ExpectedBeforeStart struct {
	Kind     string `json:"kind"`
	Phase    string `json:"phase"`
	Detail   string `json:"detail,omitempty"`
	EventID  string `json:"event_id,omitempty"`
	Sequence int64  `json:"sequence,omitempty"`
	Digest   string `json:"digest,omitempty"`
}

// Inconsistent describes a storage integrity, rollback or cross-check
// failure. Kind is "storage_integrity_failure", "rollback" or "cross_check".
type Inconsistent struct {
	Kind   string `json:"kind"`
	Store  string `json:"store,omitempty"`
	Detail string `json:"detail"`
}

// AuditEntry is one admin audit journal record in chain order.
type AuditEntry struct {
	Seq         uint64 `json:"seq"`
	Digest      string `json:"digest"`
	Link        string `json:"link"`
	Prev        string `json:"prev"`
	EventID     string `json:"event_id"`
	Kind        string `json:"kind"`
	EventDigest string `json:"event_digest"`
}

// AuditReport is the admin audit checklist view. When --since names a record
// link (or the genesis link) Entries holds only records after it and
// SinceFound is true; when --since names no record, Entries lists every record
// and SinceFound is false so an operator comparing with an off-node checklist
// sees a node behind rather than an empty clean answer.
type AuditReport struct {
	HeadSeq          uint64       `json:"head_seq"`
	HeadDigest       string       `json:"head_digest"`
	CheckpointSeq    uint64       `json:"checkpoint_seq"`
	CheckpointDigest string       `json:"checkpoint_digest"`
	Since            string       `json:"since,omitempty"`
	SinceFound       bool         `json:"since_found"`
	Entries          []AuditEntry `json:"entries"`
}

// ManifestEntryInfo is one signed manifest entry in chain order.
type ManifestEntryInfo struct {
	Seq    int    `json:"seq"`
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
	Prev   string `json:"prev"`
}

// ManifestReport is the manifest checklist view.
type ManifestReport struct {
	Present     bool                `json:"present"`
	Mode        string              `json:"mode,omitempty"`
	HeadSeq     int                 `json:"head_seq"`
	HeadDigest  string              `json:"head_digest,omitempty"`
	NextPending bool                `json:"next_pending"`
	NextAction  string              `json:"next_action,omitempty"`
	Since       string              `json:"since,omitempty"`
	SinceFound  bool                `json:"since_found"`
	Entries     []ManifestEntryInfo `json:"entries"`
}

// OfflineReport is the stable JSON schema of `a2a protected check --offline
// --json`:
//
//	{
//	  "v": 1,
//	  "mode": "normal|contained|released|retired|provisioning|unprovisioned",
//	  "roles": ["S"|"I"|"R"...],
//	  "clean": bool, "pending": bool,
//	  "first_phase": "P1|P2|P3|P4|P5" (omitted when no recovery phase acts),
//	  "recovery_pending": [{store,phase,detail?,checkpoint_seq?,checkpoint_digest?,
//	                        head_seq?,head_digest?,pending_event_id?,journals?}],
//	  "admin_pending": [{event_id,locator_type,kind?,store?,sequence?,phase,digest}],
//	  "expected_before_start": [{kind,phase,detail?,event_id?,sequence?,digest?}],
//	  "inconsistent": [{kind,store?,detail}],
//	  "audit": {head_seq,head_digest,checkpoint_seq,checkpoint_digest,since?,
//	            since_found,entries:[{seq,digest,link,prev,event_id,kind,event_digest}]},
//	  "audit_head_seq": n, "audit_head_digest": "...",
//	  "entries": [...same as audit.entries...],
//	  "manifest": {present,mode?,head_seq,head_digest?,next_pending,next_action?,
//	               since?,since_found,entries:[{seq,kind,digest,prev}]}
//	}
//
// All lists are always present (never null) and sorted deterministically; no
// timestamp, random value or map ordering appears in the document, so two runs
// over identical inputs are byte-identical.
type OfflineReport struct {
	Version             int                   `json:"v"`
	Mode                string                `json:"mode"`
	Roles               []string              `json:"roles"`
	Clean               bool                  `json:"clean"`
	Pending             bool                  `json:"pending"`
	FirstPhase          string                `json:"first_phase,omitempty"`
	RecoveryPending     []RecoveryPending     `json:"recovery_pending"`
	AdminPending        []AdminPending        `json:"admin_pending"`
	ExpectedBeforeStart []ExpectedBeforeStart `json:"expected_before_start"`
	Inconsistent        []Inconsistent        `json:"inconsistent"`
	Audit               AuditReport           `json:"audit"`
	AuditHeadSeq        uint64                `json:"audit_head_seq"`
	AuditHeadDigest     string                `json:"audit_head_digest"`
	Entries             []AuditEntry          `json:"entries"`
	Manifest            ManifestReport        `json:"manifest"`
}

type storeInspection struct {
	label      string
	storeName  delegationprovisioning.StoreName
	exists     bool
	inspected  bool
	headSeq    uint64
	headDigest string
	cpSeq      uint64
	cpDigest   string
	firstDig   string
	ahead      bool
	needsRec   bool
	journals   []JournalInfo
	prefix     []string
	genesis    string
	predSeq    uint64
	predDigest string
	err        error
}

func newOfflineReport() *OfflineReport {
	return &OfflineReport{
		Version:             ReportVersion,
		Roles:               []string{},
		RecoveryPending:     []RecoveryPending{},
		AdminPending:        []AdminPending{},
		ExpectedBeforeStart: []ExpectedBeforeStart{},
		Inconsistent:        []Inconsistent{},
		Entries:             []AuditEntry{},
		Audit:               AuditReport{Entries: []AuditEntry{}},
		Manifest:            ManifestReport{Entries: []ManifestEntryInfo{}},
	}
}

func (r *OfflineReport) addInconsistent(kind, store, detail string) {
	r.Inconsistent = append(r.Inconsistent, Inconsistent{Kind: kind, Store: store, Detail: detail})
}

func (r *OfflineReport) finalize(since string) {
	if r.Roles == nil {
		r.Roles = []string{}
	}
	if r.RecoveryPending == nil {
		r.RecoveryPending = []RecoveryPending{}
	}
	if r.AdminPending == nil {
		r.AdminPending = []AdminPending{}
	}
	if r.ExpectedBeforeStart == nil {
		r.ExpectedBeforeStart = []ExpectedBeforeStart{}
	}
	if r.Inconsistent == nil {
		r.Inconsistent = []Inconsistent{}
	}
	// Stable deterministic ordering of no-category rows is already fixed by
	// inspection order; sort pending rows by their canonical keys as a guard.
	sort.SliceStable(r.AdminPending, func(i, j int) bool {
		if r.AdminPending[i].EventID != r.AdminPending[j].EventID {
			return r.AdminPending[i].EventID < r.AdminPending[j].EventID
		}
		return r.AdminPending[i].LocatorType < r.AdminPending[j].LocatorType
	})
	r.Pending = len(r.RecoveryPending) > 0 || len(r.AdminPending) > 0 || len(r.ExpectedBeforeStart) > 0
	r.Clean = !r.Pending && len(r.Inconsistent) == 0
	r.AuditHeadSeq = r.Audit.HeadSeq
	r.AuditHeadDigest = r.Audit.HeadDigest
	r.Entries = r.Audit.Entries
	if r.Entries == nil {
		r.Entries = []AuditEntry{}
	}
	// The first recovery phase that would act is the minimum phase rank across
	// recovery_pending, admin_pending and expected_before_start rows.
	best := ""
	bestRank := 99
	consider := func(phase string) {
		rank := phaseRank(phase)
		if rank > 0 && rank < bestRank {
			bestRank = rank
			best = phase
		}
	}
	for _, p := range r.RecoveryPending {
		consider(p.Phase)
	}
	for _, p := range r.AdminPending {
		consider(p.Phase)
	}
	for _, p := range r.ExpectedBeforeStart {
		consider(p.Phase)
	}
	r.FirstPhase = best
}

func phaseRank(phase string) int {
	switch phase {
	case PhaseP1:
		return 1
	case PhaseP2:
		return 2
	case PhaseP3:
		return 3
	case PhaseP4:
		return 4
	case PhaseP5:
		return 5
	}
	return 0
}

func (r *OfflineReport) setAudit(insp *delegationadminaudit.Inspection, since string) {
	r.Audit = AuditReport{Since: since, Entries: []AuditEntry{}}
	if insp == nil {
		return
	}
	r.Audit.HeadSeq = insp.HeadSeq
	r.Audit.HeadDigest = insp.HeadDigest
	r.Audit.CheckpointSeq = insp.CheckpointSeq
	r.Audit.CheckpointDigest = insp.CheckpointDigest
	all := make([]AuditEntry, 0, len(insp.Records))
	for _, rec := range insp.Records {
		ed, err := rec.Event.Digest()
		if err != nil {
			continue
		}
		all = append(all, AuditEntry{
			Seq: rec.Seq, Digest: rec.Link, Link: rec.Link, Prev: rec.Prev,
			EventID: rec.Event.EventID, Kind: rec.Event.Kind, EventDigest: ed,
		})
	}
	start := 0
	if since != "" {
		if since == delegationadminaudit.GenesisLink {
			r.Audit.SinceFound = true
		} else {
			found := false
			for i := range all {
				if all[i].Link == since {
					start = i + 1
					found = true
					break
				}
			}
			r.Audit.SinceFound = found
		}
	}
	r.Audit.Entries = append(r.Audit.Entries, all[start:]...)
	if r.Audit.Entries == nil {
		r.Audit.Entries = []AuditEntry{}
	}
}

func roleName(r delegationprovisioning.Role) string { return string(r) }

func roleLabelForStore(s delegationprovisioning.StoreName) string {
	switch s {
	case delegationprovisioning.StoreAdminAudit:
		return "admin-audit"
	case delegationprovisioning.StorePolicy:
		return "policy"
	case delegationprovisioning.StoreProtection:
		return "protection"
	case delegationprovisioning.StoreStatus:
		return "status"
	case delegationprovisioning.StoreIssuance:
		return "issuance"
	case delegationprovisioning.StoreIntents:
		return "intents"
	case delegationprovisioning.StoreAudit:
		return "receiver-audit"
	case delegationprovisioning.StoreAdmission:
		return "admission"
	case delegationprovisioning.StoreAvailability:
		return "availability"
	case delegationprovisioning.StoreClock:
		return "clock"
	}
	return ""
}

func canonicalRecoveryLabel(store string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(store)) {
	case "admin-audit", "admin_audit":
		return "admin-audit", true
	case "policy":
		return "policy", true
	case "protection":
		return "protection", true
	case "status":
		return "status", true
	case "issuance":
		return "issuance", true
	case "intents":
		return "intents", true
	case "receiver-audit", "receiver_audit", "audit", "delegation-audit":
		return "receiver-audit", true
	case "admission":
		return "admission", true
	case "availability":
		return "availability", true
	case "clock":
		return "clock", true
	}
	return "", false
}

func storeNameForLabel(label string) (delegationprovisioning.StoreName, bool) {
	switch label {
	case "admin-audit":
		return delegationprovisioning.StoreAdminAudit, true
	case "policy":
		return delegationprovisioning.StorePolicy, true
	case "protection":
		return delegationprovisioning.StoreProtection, true
	case "status":
		return delegationprovisioning.StoreStatus, true
	case "issuance":
		return delegationprovisioning.StoreIssuance, true
	case "intents":
		return delegationprovisioning.StoreIntents, true
	case "receiver-audit":
		return delegationprovisioning.StoreAudit, true
	case "admission":
		return delegationprovisioning.StoreAdmission, true
	case "availability":
		return delegationprovisioning.StoreAvailability, true
	case "clock":
		return delegationprovisioning.StoreClock, true
	}
	return "", false
}

func inspectionErrorKind(err error) string {
	if err == nil {
		return ""
	}
	for _, rollback := range []error{
		delegationadminaudit.ErrRollback,
		delegationpolicy.ErrStorageRollback,
		delegationprotection.ErrStorageRollback,
		delegationstatus.ErrRollback,
		delegationissuance.ErrStorageRollback,
		delegationintents.ErrStorageRollback,
		delegationaudit.ErrRollback,
		delegationadmission.ErrRollback,
		delegationavailability.ErrStorageRollback,
		delegationclock.ErrStorageRollback,
	} {
		if errors.Is(err, rollback) {
			return "rollback"
		}
	}
	return "storage_integrity_failure"
}

func storeNeedsInspect(s delegationprovisioning.StoreName) bool {
	return s != delegationprovisioning.StoreAdminAudit
}

func inspectContainedStore(dataDir string, nodeKey ed25519.PrivateKey, policyKey ed25519.PublicKey, store delegationprovisioning.StoreName) *storeInspection {
	out := &storeInspection{label: roleLabelForStore(store), storeName: store,
		exists: delegationprovisioning.StoreArtifactExists(dataDir, store)}
	if !out.exists {
		return out
	}
	out.inspected = true
	dir, cp := delegationprovisioning.StorePaths(dataDir, store)
	var err error
	switch store {
	case delegationprovisioning.StorePolicy:
		if len(policyKey) != ed25519.PublicKeySize {
			out.inspected = false
			return out
		}
		var insp *delegationpolicy.RecoveryInspection
		insp, err = delegationpolicy.InspectRecovery(dir, cp, nodeKey, policyKey)
		if err == nil {
			out.headSeq, out.headDigest = uint64(insp.HeadSeq), insp.HeadDigest
			out.cpSeq, out.cpDigest = uint64(insp.CheckpointSeq), insp.CheckpointDigest
			out.ahead, out.needsRec = insp.Ahead, insp.Ahead
			out.prefix = append([]string(nil), insp.PrefixDigests...)
			out.genesis = insp.GenesisDigest
			if len(insp.PrefixDigests) > 0 {
				out.firstDig = insp.PrefixDigests[0]
			}
		}
	case delegationprovisioning.StoreProtection:
		var insp *delegationprotection.RecoveryInspection
		insp, err = delegationprotection.InspectRecovery(dir, cp, nodeKey)
		if err == nil {
			out.headSeq, out.headDigest = insp.HeadSeq, insp.HeadDigest
			out.cpSeq, out.cpDigest = insp.CheckpointSeq, insp.CheckpointDigest
			out.ahead, out.needsRec = insp.Ahead, insp.Ahead
			out.prefix = append([]string(nil), insp.PrefixDigests...)
			out.genesis = insp.GenesisDigest
			if len(insp.PrefixDigests) > 0 {
				out.firstDig = insp.PrefixDigests[0]
			}
		}
	case delegationprovisioning.StoreStatus:
		var insp *delegationstatus.RecoveryInspection
		insp, err = delegationstatus.InspectRecovery(dir, cp, nodeKey)
		if err == nil {
			out.headSeq, out.headDigest = insp.HeadSeq, insp.HeadDigest
			out.cpSeq, out.cpDigest = insp.CheckpointSeq, insp.CheckpointDigest
			out.ahead, out.needsRec = insp.Ahead, insp.NeedsRecovery
			out.prefix = append([]string(nil), insp.PrefixDigests...)
			out.genesis = insp.GenesisDigest
			if len(insp.PrefixDigests) > 0 {
				out.firstDig = insp.PrefixDigests[0]
			}
		}
	case delegationprovisioning.StoreIssuance:
		var insp *delegationissuance.RecoveryInspection
		insp, err = delegationissuance.InspectRecovery(dir, cp, nodeKey)
		if err == nil {
			out.headSeq, out.headDigest = insp.HeadSeq, insp.HeadDigest
			out.cpSeq, out.cpDigest = insp.CheckpointSeq, insp.CheckpointDigest
			out.ahead, out.needsRec = insp.Ahead, insp.Ahead
			out.prefix = append([]string(nil), insp.PrefixDigests...)
			out.genesis = insp.GenesisDigest
			out.firstDig = insp.GenesisDigest
		}
	case delegationprovisioning.StoreIntents:
		var insp *delegationintents.RecoveryInspection
		insp, err = delegationintents.InspectRecovery(dir, cp, nodeKey)
		if err == nil {
			out.headSeq, out.headDigest = insp.HeadSeq, insp.HeadDigest
			out.cpSeq, out.cpDigest = insp.CheckpointSeq, insp.CheckpointDigest
			out.ahead, out.needsRec = insp.Ahead, insp.Ahead
			out.prefix = append([]string(nil), insp.PrefixDigests...)
			out.genesis = insp.GenesisDigest
			out.firstDig = insp.GenesisDigest
		}
	case delegationprovisioning.StoreAudit:
		var insp *delegationaudit.RecoveryInspection
		insp, err = delegationaudit.InspectRecovery(dir, cp, nodeKey)
		if err == nil {
			out.headSeq, out.headDigest = insp.HeadSeq, insp.HeadDigest
			out.cpSeq, out.cpDigest = insp.CheckpointSeq, insp.CheckpointDigest
			out.ahead, out.needsRec = insp.Ahead, insp.Ahead
			out.prefix = append([]string(nil), insp.PrefixDigests...)
			out.genesis = insp.GenesisDigest
			out.firstDig = insp.GenesisDigest
		}
	case delegationprovisioning.StoreAdmission:
		var insp *delegationadmission.RecoveryInspection
		insp, err = delegationadmission.InspectRecovery(dir, cp, nodeKey, nil)
		if err == nil {
			out.headSeq, out.headDigest = insp.HeadSeq, insp.HeadDigest
			out.cpSeq, out.cpDigest = insp.CheckpointSeq, insp.CheckpointDigest
			out.ahead, out.needsRec = insp.Ahead, insp.NeedsRecovery
			out.prefix = append([]string(nil), insp.PrefixDigests...)
			out.genesis = insp.GenesisDigest
			out.firstDig = insp.GenesisDigest
			for _, j := range insp.Journals {
				out.journals = append(out.journals, JournalInfo{
					Name: j.Name, CheckpointSeq: j.CheckpointSeq, CheckpointDigest: j.CheckpointDigest,
					HeadSeq: j.HeadSeq, HeadDigest: j.HeadDigest, NeedsRecovery: j.NeedsRecovery,
				})
			}
		}
	case delegationprovisioning.StoreAvailability:
		var insp *delegationavailability.RecoveryInspection
		insp, err = delegationavailability.InspectRecovery(dir, cp, nodeKey)
		if err == nil {
			out.headSeq, out.headDigest = insp.HeadSeq, insp.HeadDigest
			out.cpSeq, out.cpDigest = insp.CheckpointSeq, insp.CheckpointDigest
			out.ahead, out.needsRec = insp.Ahead, insp.Ahead
			out.prefix = append([]string(nil), insp.PrefixDigests...)
			out.genesis = insp.GenesisDigest
			out.firstDig = insp.GenesisDigest
		}
	case delegationprovisioning.StoreClock:
		var insp *delegationclock.RecoveryInspection
		insp, err = delegationclock.InspectRecovery(dir, cp, nodeKey)
		if err == nil {
			out.headSeq, out.headDigest = insp.HeadSeq, insp.HeadDigest
			out.cpSeq, out.cpDigest = insp.CheckpointSeq, insp.CheckpointDigest
			out.ahead, out.needsRec = insp.Ahead, insp.Ahead
			out.prefix = append([]string(nil), insp.PrefixDigests...)
			out.genesis = insp.GenesisDigest
			out.firstDig = insp.GenesisDigest
			out.predSeq, out.predDigest = insp.PredecessorSeq, insp.PredecessorDigest
		}
	}
	if err != nil {
		out.inspected = false
		out.firstDig = ""
		out.err = err
	}
	return out
}
