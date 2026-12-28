package delegationcheck

import (
	"crypto/ed25519"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
)

// SwitchesSummary is the configured delegation/protection switch state.
type SwitchesSummary struct {
	DelegationPolicy   bool `json:"delegation_policy_enabled"`
	DelegationStatus   bool `json:"delegation_status_enabled"`
	DelegationIssuer   bool `json:"delegation_issuer_enabled"`
	DelegationReceiver bool `json:"delegation_receiver_enabled"`
	DelegationClock    bool `json:"delegation_clock_enabled"`
	Protection         bool `json:"protection_enabled"`
}

// PolicySummary is the installed policy head summary.
type PolicySummary struct {
	Present      bool   `json:"present"`
	Seq          int64  `json:"seq"`
	Digest       string `json:"digest,omitempty"`
	KeyID        string `json:"key_id,omitempty"`
	RosterSeq    int64  `json:"roster_seq"`
	RosterDigest string `json:"roster_digest,omitempty"`
	IssuedAt     string `json:"issued_at,omitempty"`
	NotAfter     string `json:"not_after,omitempty"`
}

// ProtectionSummary is the protection head summary.
type ProtectionSummary struct {
	Present     bool   `json:"present"`
	Revision    uint64 `json:"revision"`
	Digest      string `json:"digest,omitempty"`
	PrevDigest  string `json:"prev_digest,omitempty"`
	State       string `json:"state"`
	AllDisabled bool   `json:"all_disabled"`
	Audited     bool   `json:"audited"`
}

// StoreSummary reports one store's head and checkpoint digests.
type StoreSummary struct {
	Present          bool          `json:"present"`
	HeadSeq          uint64        `json:"head_seq"`
	HeadDigest       string        `json:"head_digest,omitempty"`
	CheckpointSeq    uint64        `json:"checkpoint_seq"`
	CheckpointDigest string        `json:"checkpoint_digest,omitempty"`
	NeedsRecovery    bool          `json:"needs_recovery,omitempty"`
	Journals         []JournalInfo `json:"journals,omitempty"`
	Error            string        `json:"error,omitempty"`
}

// LifecycleEntrySummary is the last manifest lifecycle entry.
type LifecycleEntrySummary struct {
	Seq       int    `json:"seq"`
	Kind      string `json:"kind"`
	Digest    string `json:"digest"`
	Prev      string `json:"prev"`
	EventTime string `json:"event_time,omitempty"`
}

// SummaryReport is the stable JSON schema of `a2a protected summary --json`
// and GET /local/v1/protected/summary:
//
//	{
//	  "v": 1,
//	  "node_id": "n1",
//	  "mode": "normal|...",
//	  "roles": ["S"|"I"|"R"...],
//	  "profile": "first",
//	  "switches": {delegation_policy_enabled,... protection_enabled},
//	  "policy": {present,seq,digest?,key_id?,roster_seq,roster_digest?,issued_at?,not_after?},
//	  "protection": {present,revision,digest?,prev_digest?,state,all_disabled,audited},
//	  "stores": {
//	    "admin_audit": {present,head_seq,head_digest?,checkpoint_seq,
//	                    checkpoint_digest?,needs_recovery?,journals?,error?},
//	    ... one entry per provisioning store in canonical order ...
//	  },
//	  "pending_records": n,
//	  "last_lifecycle_entry": {seq,kind,digest,prev,event_time?},
//	  "ready": bool,
//	  "ready_state": "ready"|"not_ready",
//	  "readiness": {...same LiveReport schema as check --live...}
//	}
//
// No private key, token, challenge, credential, envelope or payload text is
// included. Output is deterministic for identical on-disk state.
type SummaryReport struct {
	Version            int                     `json:"v"`
	NodeID             string                  `json:"node_id"`
	Mode               string                  `json:"mode"`
	Roles              []string                `json:"roles"`
	Profile            string                  `json:"profile,omitempty"`
	Switches           SwitchesSummary         `json:"switches"`
	Policy             PolicySummary           `json:"policy"`
	Protection         ProtectionSummary       `json:"protection"`
	Stores             map[string]StoreSummary `json:"stores"`
	PendingRecords     int                     `json:"pending_records"`
	PendingError       string                  `json:"pending_error,omitempty"`
	LastLifecycleEntry LifecycleEntrySummary   `json:"last_lifecycle_entry"`
	Ready              bool                    `json:"ready"`
	ReadyState         string                  `json:"ready_state"`
	Readiness          *LiveReport             `json:"readiness"`
}

// Summary computes the read-only node summary. It acquires no lock and never
// mutates any artifact; a running daemon can answer it concurrently.
func Summary(dataDir string) (*SummaryReport, error) {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return nil, err
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		return nil, err
	}
	switches := delegationprovisioning.SwitchesFromConfig(cfg)
	mi, merr := delegationprovisioning.InspectManifest(dataDir, cfg.NodeID, keys.Sign, switches)
	out := &SummaryReport{
		Version: ReportVersion,
		NodeID:  cfg.NodeID,
		Roles:   []string{},
		Switches: SwitchesSummary{
			DelegationPolicy:   cfg.DelegationPolicyEnabled,
			DelegationStatus:   cfg.DelegationStatusEnabled,
			DelegationIssuer:   cfg.DelegationIssuerEnabled,
			DelegationReceiver: cfg.DelegationReceiverEnabled,
			DelegationClock:    cfg.DelegationClockEnabled,
			Protection:         cfg.ProtectionEnabled,
		},
		Stores:     map[string]StoreSummary{},
		Protection: ProtectionSummary{State: "absent"},
	}
	if merr != nil {
		out.Mode = ""
		out.Readiness = &LiveReport{Version: ReportVersion, Roles: []string{}, State: "not_ready", Reason: merr.Error(), Predicates: []Predicate{}}
		out.Ready = false
		out.ReadyState = "not_ready"
		return out, nil
	}
	out.Mode = string(mi.Mode)
	for _, r := range mi.Roles {
		out.Roles = append(out.Roles, string(r))
	}
	if len(mi.Entries) > 0 {
		out.Profile = mi.Entries[0].Profile
	}
	policyPub, _ := cfg.PolicyPublicKey()

	// Policy head summary.
	if delegationprovisioning.StoreArtifactExists(dataDir, delegationprovisioning.StorePolicy) {
		dir, cp := delegationprovisioning.StorePaths(dataDir, delegationprovisioning.StorePolicy)
		if len(policyPub) == ed25519.PublicKeySize {
			if insp, ierr := delegationpolicy.InspectRecovery(dir, cp, keys.Sign, policyPub); ierr == nil {
				seq := insp.HeadSeq
				if seq > 0 {
					if p, perr := delegationpolicy.InspectPolicyAt(dir, cp, keys.Sign, policyPub, seq); perr == nil && p != nil {
						d, _ := p.Digest()
						if d == "" {
							d = insp.HeadDigest
						}
						out.Policy = PolicySummary{
							Present: true, Seq: seq, Digest: d, KeyID: p.KeyID,
							RosterSeq: p.RosterSeq, RosterDigest: p.RosterDigest,
							IssuedAt: p.IssuedAt, NotAfter: p.NotAfter,
						}
					}
				}
			}
		}
	}

	// Stores summary in canonical order.
	for _, store := range provisioningStoreOrder() {
		si := inspectContainedStore(dataDir, keys.Sign, policyPub, store)
		ss := StoreSummary{
			Present: si.exists, HeadSeq: si.headSeq, HeadDigest: si.headDigest,
			CheckpointSeq: si.cpSeq, CheckpointDigest: si.cpDigest,
			NeedsRecovery: si.needsRec, Journals: si.journals,
		}
		if si.err != nil {
			ss.Error = si.err.Error()
		}
		out.Stores[string(store)] = ss
	}
	// Admin audit store summary.
	{
		dir := filepath.Join(dataDir, "state", "delegation-admin-audit")
		cp := filepath.Join(dataDir, "protected", "delegation-admin-audit.head")
		ss := StoreSummary{}
		if fi, derr := lstat(dir); derr == nil && fi.IsDir() {
			ss.Present = true
		}
		if fi, cerr := lstat(cp); cerr == nil && fi.Mode().IsRegular() {
			ss.Present = true
		}
		if ss.Present {
			if insp, ierr := delegationadminaudit.InspectAllowAhead(dir, cp, keys.Sign); ierr == nil {
				ss.HeadSeq, ss.HeadDigest = insp.HeadSeq, insp.HeadDigest
				ss.CheckpointSeq, ss.CheckpointDigest = insp.CheckpointSeq, insp.CheckpointDigest
				ss.NeedsRecovery = insp.Ahead
			} else {
				ss.Error = ierr.Error()
			}
		}
		out.Stores[string(delegationprovisioning.StoreAdminAudit)] = ss
	}

	// Protection summary.
	if delegationprovisioning.StoreArtifactExists(dataDir, delegationprovisioning.StoreProtection) {
		dir := filepath.Join(dataDir, "state", "protection")
		cp := filepath.Join(dataDir, "protected", "protection.head")
		if insp, ierr := delegationprotection.InspectRecovery(dir, cp, keys.Sign); ierr == nil && insp.Head != nil {
			head := insp.Head
			state := protectionState(head)
			audited, _ := protectionAudited(dataDir, cfg, keys)
			out.Protection = ProtectionSummary{
				Present: true, Revision: head.Revision, Digest: insp.HeadDigest,
				PrevDigest: head.PrevDigest, State: state,
				AllDisabled: delegationprovisioning.IsAllDisabled(head), Audited: audited,
			}
		} else if ierr != nil {
			out.Protection = ProtectionSummary{Present: true, State: "error:" + ierr.Error()}
		}
	}

	// Pending record count.
	if pending, perr := delegationwriteahead.Inspect(dataDir, keys.Sign); perr != nil {
		out.PendingError = perr.Error()
	} else {
		out.PendingRecords = len(pending)
	}

	// Last lifecycle entry from the current manifest.
	if len(mi.Entries) > 0 {
		e := mi.Entries[len(mi.Entries)-1]
		d := ""
		if len(mi.EntryDigests) == len(mi.Entries) {
			d = mi.EntryDigests[len(mi.EntryDigests)-1]
		}
		out.LastLifecycleEntry = LifecycleEntrySummary{
			Seq: len(mi.Entries), Kind: string(e.Kind), Digest: d,
			Prev: e.Prev, EventTime: e.EventTime,
		}
	}

	// Readiness agrees with check --live and the daemon's run/ready.json.
	live, lerr := Live(dataDir)
	if lerr != nil {
		out.Ready = false
		out.ReadyState = "not_ready"
		out.Readiness = &LiveReport{Version: ReportVersion, Roles: []string{}, State: "not_ready", Reason: lerr.Error(), Predicates: []Predicate{}}
	} else {
		out.Ready = live.Ready
		out.ReadyState = live.State
		out.Readiness = live
	}
	return out, nil
}

func protectionState(head *delegationprotection.Change) string {
	if head == nil || delegationprovisioning.IsAllDisabled(head) {
		return "disabled"
	}
	enforced := head.DefaultState == delegationprotection.RequiredFresh
	observe := head.DefaultState == delegationprotection.Observe
	for _, r := range head.Rules {
		switch r.State {
		case delegationprotection.RequiredFresh:
			enforced = true
		case delegationprotection.Observe:
			observe = true
		}
	}
	if enforced {
		return "enforced"
	}
	if observe {
		return "observe"
	}
	return "disabled"
}
