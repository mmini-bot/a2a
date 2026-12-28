package delegationcaller

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

// ApproveOptions configures approval creation on the policy workstation.
type ApproveOptions struct {
	DataDir      string
	RequestRaw   []byte
	CandidateRaw []byte
	Roster       *roster.Roster
	RosterRaw    []byte
	PolicyPriv   ed25519.PrivateKey
	Confirm      string
	Now          time.Time
	// Display is called after all verification succeeds and before --confirm is
	// checked, so the operator can see the rule and approval digest.
	Display func(*PreparedApproval)
	// OutputPaths overrides the caller-approval.json destinations. The default
	// writes <dataDir>/caller-approval.json and protected/caller-approval.json.
	OutputPaths []string
}

// PreparedApproval is a verified approval candidate before confirmation.
type PreparedApproval struct {
	Approval        *delegationfirstprofile.Approval
	Digest          string
	Rule            delegationpolicy.Rule
	Request         *Request
	RequestDigest   string
	ScopeDigest     string
	CandidateDigest string
	RosterSeq       int64
	RosterDigest    string
}

// ApproveResult reports a signed or re-emitted approval.
type ApproveResult struct {
	Approval       *delegationfirstprofile.Approval
	ApprovalRaw    []byte
	ApprovalDigest string
	RequestDigest  string
	ScopeDigest    string
	LedgerPath     string
	ApprovalPaths  []string
	Reused         bool
}

var faultAfterLedgerAppend func(string) error

func (o *ApproveOptions) now() time.Time {
	if o.Now.IsZero() {
		return time.Now().UTC()
	}
	return o.Now.UTC()
}

// PrepareApproval verifies the request, candidate, roster and challenge and
// builds the unsigned approval object and its confirm digest.
func PrepareApproval(opts ApproveOptions) (*PreparedApproval, error) {
	if opts.DataDir == "" || len(opts.PolicyPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: data dir and policy signing key are required", ErrInvalid)
	}
	if opts.Roster == nil || len(opts.RosterRaw) == 0 || opts.Roster.Seq == 0 {
		return nil, fmt.Errorf("%w: authenticated roster is required", ErrInvalid)
	}
	candidate, _, err := delegationpolicy.ParseCandidate(opts.CandidateRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: candidate: %v", ErrInvalid, err)
	}
	if err := delegationfirstprofile.CheckRosterPins(candidate, opts.RosterRaw, opts.Roster); err != nil {
		return nil, err
	}
	if err := delegationfirstprofile.CheckPolicy(candidate, opts.Roster); err != nil {
		return nil, err
	}
	var loose Request
	if err := jcs.Unmarshal(opts.RequestRaw, &loose); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if !identity.ValidNodeID(loose.SubjectNode) {
		return nil, fmt.Errorf("%w: subject_node", ErrInvalidRequest)
	}
	node, ok := opts.Roster.Lookup(loose.SubjectNode)
	if !ok {
		return nil, fmt.Errorf("%w: subject node %q is not in the authenticated roster", ErrInvalidRequest, loose.SubjectNode)
	}
	nodePub, err := identity.ParseSignKey(node.SignKey)
	if err != nil {
		return nil, fmt.Errorf("%w: roster node signing key: %v", ErrInvalid, err)
	}
	req, err := VerifyRequest(opts.RequestRaw, nodePub)
	if err != nil {
		return nil, err
	}
	if req.SubjectNode != loose.SubjectNode || !node.HasAgent(req.Agent) {
		return nil, fmt.Errorf("%w: agent %q is not hosted by subject node %q in the authenticated roster", ErrInvalidRequest, req.Agent, req.SubjectNode)
	}
	now := opts.now()
	exp, err := req.expiresAt()
	if err != nil || !now.Before(exp) {
		return nil, fmt.Errorf("%w: challenge expired at %s", ErrExpired, req.ExpiresAt)
	}
	var rule *delegationpolicy.Rule
	for i := range candidate.Rules {
		if candidate.Rules[i].RuleID == req.RuleID {
			rule = &candidate.Rules[i]
			break
		}
	}
	if rule == nil {
		return nil, fmt.Errorf("%w: request rule %q is not in the candidate policy", ErrInvalid, req.RuleID)
	}
	if rule.CallerKey != req.CallerKey || rule.SubjectNode != req.SubjectNode || rule.SubjectAgent != req.Agent {
		return nil, fmt.Errorf("%w: candidate rule %q does not match the request caller_key, subject_node and subject_agent", ErrInvalid, req.RuleID)
	}
	scope, err := delegationfirstprofile.ScopeDigest(candidate, *rule)
	if err != nil {
		return nil, err
	}
	candidateDigest, err := candidate.Digest()
	if err != nil {
		return nil, err
	}
	rosterDigest, err := roster.Hash(opts.RosterRaw)
	if err != nil {
		return nil, err
	}
	approval := &delegationfirstprofile.Approval{
		ChallengeID:     req.ChallengeID,
		RequestDigest:   digestBytes(opts.RequestRaw),
		Agent:           req.Agent,
		CallerKey:       req.CallerKey,
		RuleID:          req.RuleID,
		ScopeDigest:     scope,
		CandidateDigest: candidateDigest,
		RosterSeq:       int64(opts.Roster.Seq),
		RosterDigest:    rosterDigest,
	}
	digest, err := delegationfirstprofile.ApprovalDigest(approval)
	if err != nil {
		return nil, err
	}
	return &PreparedApproval{
		Approval: approval, Digest: digest, Rule: *rule, Request: req,
		RequestDigest: digestBytes(opts.RequestRaw), ScopeDigest: scope,
		CandidateDigest: candidateDigest, RosterSeq: int64(opts.Roster.Seq), RosterDigest: rosterDigest,
	}, nil
}

// ReadLedger reads and strictly validates the approval ledger at path. A
// missing file is an empty ledger; a truncated or corrupt tail refuses.
func ReadLedger(path string, policyKey ed25519.PublicKey) ([]*delegationfirstprofile.LedgerRecord, [][]byte, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if len(raw) == 0 {
		return nil, nil, nil
	}
	if raw[len(raw)-1] != '\n' {
		return nil, nil, ErrLedgerTruncated
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	records := make([]*delegationfirstprofile.LedgerRecord, 0, len(lines))
	approvalsRaw := make([][]byte, 0, len(lines))
	for i, line := range lines {
		if line == "" {
			return nil, nil, fmt.Errorf("%w: ledger line %d is empty", ErrInvalid, i+1)
		}
		rec, _, perr := delegationfirstprofile.ParseLedgerRecord([]byte(line), policyKey)
		if perr != nil {
			return nil, nil, fmt.Errorf("ledger line %d: %w", i+1, perr)
		}
		decoded, derr := base64.StdEncoding.Strict().DecodeString(rec.ApprovalBytes)
		if derr != nil {
			return nil, nil, fmt.Errorf("%w: ledger line %d approval bytes", ErrInvalid, i+1)
		}
		records = append(records, rec)
		approvalsRaw = append(approvalsRaw, decoded)
	}
	return records, approvalsRaw, nil
}

// Approve verifies the request and candidate, requires --confirm equal to the
// approval digest, and under the exclusive ledger lock re-emits a matching
// recorded approval or signs, appends and writes a new one.
func Approve(opts ApproveOptions) (*ApproveResult, error) {
	prep, err := PrepareApproval(opts)
	if err != nil {
		return nil, err
	}
	if opts.Display != nil {
		opts.Display(prep)
	}
	if opts.Confirm == "" {
		return nil, fmt.Errorf("%w: --confirm is required; approval digest is %s", ErrConfirm, prep.Digest)
	}
	if opts.Confirm != prep.Digest {
		return nil, fmt.Errorf("%w: --confirm %q does not equal approval digest %s", ErrConfirm, opts.Confirm, prep.Digest)
	}
	policyPub := opts.PolicyPriv.Public().(ed25519.PublicKey)
	if err := os.MkdirAll(protectedDir(opts.DataDir), 0o700); err != nil {
		return nil, err
	}
	ledgerPath := LedgerPath(opts.DataDir)
	unlock, err := lockFile(LedgerLockPath(opts.DataDir))
	if err != nil {
		return nil, err
	}
	defer unlock()
	records, rawApprovals, err := ReadLedger(ledgerPath, policyPub)
	if err != nil {
		return nil, err
	}
	for i, rec := range records {
		if rec.ChallengeID != prep.Approval.ChallengeID {
			continue
		}
		stored, verr := delegationfirstprofile.VerifyApproval(rawApprovals[i], policyPub)
		if verr != nil {
			return nil, verr
		}
		storedDigest, derr := delegationfirstprofile.ApprovalDigest(stored)
		if derr != nil || storedDigest != prep.Digest {
			return nil, fmt.Errorf("%w: challenge_id %q is already recorded with approval digest %s, not %s", ErrReplay, prep.Approval.ChallengeID, storedDigest, prep.Digest)
		}
		paths, werr := writeApprovalOutputs(opts, rawApprovals[i])
		if werr != nil {
			return nil, werr
		}
		return &ApproveResult{Approval: stored, ApprovalRaw: rawApprovals[i], ApprovalDigest: storedDigest,
			RequestDigest: prep.RequestDigest, ScopeDigest: stored.ScopeDigest, LedgerPath: ledgerPath, ApprovalPaths: paths, Reused: true}, nil
	}
	signed, err := delegationfirstprofile.SignApproval(prep.Approval, opts.PolicyPriv)
	if err != nil {
		return nil, err
	}
	rec := delegationfirstprofile.LedgerRecord{
		ChallengeID:   prep.Approval.ChallengeID,
		ScopeDigest:   prep.Approval.ScopeDigest,
		ApprovalBytes: base64.StdEncoding.EncodeToString(signed),
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	existing, rerr := os.ReadFile(ledgerPath)
	if rerr != nil && !os.IsNotExist(rerr) {
		return nil, rerr
	}
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		return nil, ErrLedgerTruncated
	}
	newData := make([]byte, 0, len(existing)+len(line)+1)
	newData = append(newData, existing...)
	newData = append(newData, line...)
	newData = append(newData, '\n')
	if _, err := secretfile.Write(ledgerPath, newData, 0o600, secretfile.Key); err != nil {
		return nil, err
	}
	if faultAfterLedgerAppend != nil {
		if ferr := faultAfterLedgerAppend(prep.Digest); ferr != nil {
			return nil, ferr
		}
	}
	paths, err := writeApprovalOutputs(opts, signed)
	if err != nil {
		return nil, err
	}
	return &ApproveResult{Approval: prep.Approval, ApprovalRaw: signed, ApprovalDigest: prep.Digest,
		RequestDigest: prep.RequestDigest, ScopeDigest: prep.ScopeDigest, LedgerPath: ledgerPath, ApprovalPaths: paths}, nil
}

func writeApprovalOutputs(opts ApproveOptions, raw []byte) ([]string, error) {
	paths := opts.OutputPaths
	if len(paths) == 0 {
		paths = []string{ApprovalOutputPath(opts.DataDir), ProtectedApprovalOutputPath(opts.DataDir)}
		if wd, err := os.Getwd(); err == nil {
			paths = append(paths, filepath.Join(wd, "caller-approval.json"))
		}
	}
	written := make([]string, 0, len(paths))
	for _, path := range paths {
		if path == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if _, err := secretfile.Write(path, raw, 0o600, secretfile.Key); err != nil {
			return nil, err
		}
		if _, err := fsutil.SyncDir(filepath.Dir(path)); err != nil {
			return nil, err
		}
		written = append(written, path)
	}
	return written, nil
}
