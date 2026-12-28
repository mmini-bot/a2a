package delegationcaller

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

const (
	// RegistrationDomain is the caller-signature domain of section 6.1.
	RegistrationDomain = "delegation-caller-registration-v1"
	// RequestType is the caller request document type.
	RequestType = "delegation.caller.request"
	// DefaultDomain is used when no trust domain is configured locally.
	DefaultDomain = "protected-delegation"
	// ChallengeLifetime is the 15-minute challenge validity of section 6.1.
	ChallengeLifetime = 15 * time.Minute
)

var (
	challengeRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	digestRe    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	kidRe       = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)

	faultAfterNextKey               func() error
	faultAfterRequestWrite          func() error
	faultAfterDiscardRequestRemoval func() error
	faultAfterDiscardPublicRemoval  func() error
	faultAfterDiscardRetirement     func() error
)

// Request is the node-countersigned caller registration request of section
// 6.1. The caller signature covers the JCS unsigned body prefixed with the
// registration domain; the node countersignature covers the caller-signed
// body prefixed with the same domain.
type Request struct {
	V           int    `json:"v"`
	Type        string `json:"type"`
	Domain      string `json:"domain"`
	SubjectNode string `json:"subject_node"`
	Agent       string `json:"agent"`
	CallerKey   string `json:"caller_key"`
	RuleID      string `json:"rule_id"`
	Challenge   string `json:"challenge"`
	ChallengeID string `json:"challenge_id"`
	ExpiresAt   string `json:"expires_at"`
	Sig         string `json:"sig,omitempty"`
	NodeSig     string `json:"node_sig,omitempty"`
}

func validText(s string, max int) bool {
	return s != "" && len(s) <= max && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}

func validRuleID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}

func decodeSig(s string) ([]byte, error) {
	if len(s) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return nil, fmt.Errorf("%w: signature length", ErrInvalidRequest)
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(b) != s {
		return nil, fmt.Errorf("%w: signature encoding", ErrInvalidRequest)
	}
	return b, nil
}

func (r *Request) validateFields() error {
	if r == nil || r.V != 1 || r.Type != RequestType {
		return fmt.Errorf("%w: header", ErrInvalidRequest)
	}
	if !validText(r.Domain, 128) {
		return fmt.Errorf("%w: domain", ErrInvalidRequest)
	}
	if !identity.ValidNodeID(r.SubjectNode) {
		return fmt.Errorf("%w: subject_node", ErrInvalidRequest)
	}
	if !identity.ValidAgentName(r.Agent) {
		return fmt.Errorf("%w: agent", ErrInvalidRequest)
	}
	pub, err := identity.ParseSignKey(r.CallerKey)
	if err != nil || identity.SignKeyString(pub) != r.CallerKey {
		return fmt.Errorf("%w: caller_key", ErrInvalidRequest)
	}
	if !validRuleID(r.RuleID) {
		return fmt.Errorf("%w: rule_id", ErrInvalidRequest)
	}
	if !challengeRe.MatchString(r.Challenge) {
		return fmt.Errorf("%w: challenge must be 32 lowercase random bytes in hex", ErrInvalidRequest)
	}
	if !validText(r.ChallengeID, 128) || strings.ContainsAny(r.ChallengeID, "/\\") {
		return fmt.Errorf("%w: challenge_id", ErrInvalidRequest)
	}
	if t, err := ids.Parse(r.ExpiresAt); err != nil || t.IsZero() || ids.Format(t) != r.ExpiresAt {
		return fmt.Errorf("%w: expires_at", ErrInvalidRequest)
	}
	return nil
}

func (r *Request) callerMessage() ([]byte, error) {
	u := *r
	u.Sig = ""
	u.NodeSig = ""
	body, err := jcs.Marshal(&u)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	return append([]byte(RegistrationDomain+"\n"), body...), nil
}

func (r *Request) nodeMessage() ([]byte, error) {
	u := *r
	u.NodeSig = ""
	body, err := jcs.Marshal(&u)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	return append([]byte(RegistrationDomain+"\n"), body...), nil
}

// SignRequest signs r with the caller key and countersigns with the node key.
func SignRequest(r *Request, callerPriv, nodePriv ed25519.PrivateKey) ([]byte, error) {
	if r == nil || len(callerPriv) != ed25519.PrivateKeySize || len(nodePriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: request and two keys are required", ErrInvalidRequest)
	}
	if err := r.validateFields(); err != nil {
		return nil, err
	}
	callerPub := callerPriv.Public().(ed25519.PublicKey)
	if identity.SignKeyString(callerPub) != r.CallerKey {
		return nil, fmt.Errorf("%w: caller_key does not match caller signing key", ErrInvalidRequest)
	}
	r.Sig, r.NodeSig = "", ""
	msg, err := r.callerMessage()
	if err != nil {
		return nil, err
	}
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(callerPriv, msg))
	nmsg, err := r.nodeMessage()
	if err != nil {
		return nil, err
	}
	r.NodeSig = base64.StdEncoding.EncodeToString(ed25519.Sign(nodePriv, nmsg))
	raw, err := jcs.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	return raw, nil
}

// VerifyRequest decodes raw strictly, verifies the caller proof of possession
// and the node countersignature, and returns the request.
func VerifyRequest(raw []byte, nodePub ed25519.PublicKey) (*Request, error) {
	if len(nodePub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: node public key is required", ErrInvalidRequest)
	}
	var r Request
	if err := jcs.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	canonical, err := jcs.Marshal(&r)
	if err != nil || string(canonical) != string(raw) {
		return nil, fmt.Errorf("%w: request is not canonical JCS", ErrInvalidRequest)
	}
	if err := r.validateFields(); err != nil {
		return nil, err
	}
	callerPub, err := identity.ParseSignKey(r.CallerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: caller_key", ErrInvalidRequest)
	}
	sig, err := decodeSig(r.Sig)
	if err != nil {
		return nil, err
	}
	msg, err := r.callerMessage()
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(callerPub, msg, sig) {
		return nil, fmt.Errorf("%w: caller proof of possession failed", ErrInvalidRequest)
	}
	nsig, err := decodeSig(r.NodeSig)
	if err != nil {
		return nil, err
	}
	nmsg, err := r.nodeMessage()
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(nodePub, nmsg, nsig) {
		return nil, fmt.Errorf("%w: node countersignature failed", ErrInvalidRequest)
	}
	return &r, nil
}

// Digest returns the request_digest: SHA-256 over the canonical signed request
// bytes, prefixed "sha256:".
func (r *Request) Digest() (string, error) {
	if r == nil {
		return "", fmt.Errorf("%w: nil request", ErrInvalidRequest)
	}
	raw, err := jcs.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	return digestBytes(raw), nil
}

func digestBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// RequestDigest returns SHA-256 over raw with the canonical "sha256:" prefix.
func RequestDigest(raw []byte) string { return digestBytes(raw) }

func (r *Request) expiresAt() (time.Time, error) {
	return ids.Parse(r.ExpiresAt)
}

// VerifyRequestOptions checks one staged or published request against the node,
// authenticated roster, installed policy and clock.
type VerifyRequestOptions struct {
	NodeID    string
	NodeKey   ed25519.PrivateKey
	Roster    *roster.Roster
	Policy    *delegationpolicy.Policy
	Now       time.Time
	Unexpired bool
}

// VerifyRequestForNode verifies a request's signatures, shape, roster binding,
// optional policy rule binding and expiry.
func VerifyRequestForNode(raw []byte, opts VerifyRequestOptions) (*Request, error) {
	if len(opts.NodeKey) != ed25519.PrivateKeySize || !identity.ValidNodeID(opts.NodeID) {
		return nil, fmt.Errorf("%w: node identity is required", ErrInvalidRequest)
	}
	nodePub := opts.NodeKey.Public().(ed25519.PublicKey)
	r, err := VerifyRequest(raw, nodePub)
	if err != nil {
		return nil, err
	}
	if r.SubjectNode != opts.NodeID {
		return nil, fmt.Errorf("%w: subject_node %q is not this node %q", ErrInvalidRequest, r.SubjectNode, opts.NodeID)
	}
	if opts.Roster != nil {
		node, ok := opts.Roster.Lookup(opts.NodeID)
		if !ok {
			return nil, fmt.Errorf("%w: node %q is not in the authenticated roster", ErrInvalidRequest, opts.NodeID)
		}
		if node.SignKey != identity.SignKeyString(nodePub) {
			return nil, fmt.Errorf("%w: node key does not match the authenticated roster", ErrInvalidRequest)
		}
		if !node.HasAgent(r.Agent) {
			return nil, fmt.Errorf("%w: agent %q is not hosted by subject node %q in the authenticated roster", ErrInvalidRequest, r.Agent, opts.NodeID)
		}
	}
	if opts.Policy != nil {
		found := false
		for i := range opts.Policy.Rules {
			rule := &opts.Policy.Rules[i]
			if rule.RuleID != r.RuleID {
				continue
			}
			if rule.CallerKey != r.CallerKey || rule.SubjectNode != r.SubjectNode || rule.SubjectAgent != r.Agent {
				return nil, fmt.Errorf("%w: policy rule %q does not match the request caller_key, subject_node and subject_agent", ErrInvalidRequest, r.RuleID)
			}
			found = true
			break
		}
		if !found {
			return nil, fmt.Errorf("%w: request rule %q is not in the installed policy", ErrInvalidRequest, r.RuleID)
		}
	}
	if opts.Unexpired {
		now := opts.Now
		if now.IsZero() {
			now = time.Now().UTC()
		}
		exp, err := r.expiresAt()
		if err != nil || !now.Before(exp) {
			return nil, fmt.Errorf("%w: challenge expired at %s", ErrExpired, r.ExpiresAt)
		}
	}
	return r, nil
}

// StagedRequest is one verified staged caller request.
type StagedRequest struct {
	Name    string
	Path    string
	Raw     []byte
	Request *Request
	Digest  string
}

func listDirRequests(dir string) ([]StagedRequest, error) {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", ErrInvalidRequest, dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	out := make([]StagedRequest, 0, len(entries))
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			return nil, fmt.Errorf("%w: unexpected entry %q in %s", ErrInvalidRequest, name, dir)
		}
		path := filepath.Join(dir, name)
		fi, lerr := os.Lstat(path)
		if lerr != nil || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %q is not a regular file", ErrInvalidRequest, name)
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil, rerr
		}
		if len(raw) > 64<<10 {
			return nil, fmt.Errorf("%w: request %q is too large", ErrInvalidRequest, name)
		}
		out = append(out, StagedRequest{Name: name, Path: path, Raw: raw, Digest: digestBytes(raw)})
	}
	return out, nil
}

// ListStagedFiles lists the raw files in staging/delegation without verifying
// them. Used to refuse an unlisted staged file before trusting its bytes.
func ListStagedFiles(dataDir string) ([]StagedRequest, error) {
	return listDirRequests(StagingDir(dataDir))
}

// ListStagedRequests lists and verifies every file in staging/delegation.
func ListStagedRequests(dataDir string, opts VerifyRequestOptions) ([]StagedRequest, error) {
	if opts.Unexpired && opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	items, err := listDirRequests(StagingDir(dataDir))
	if err != nil {
		return nil, err
	}
	for i := range items {
		req, err := VerifyRequestForNode(items[i].Raw, opts)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", items[i].Name, err)
		}
		items[i].Request = req
	}
	return items, nil
}

// ListPublishedRequests verifies and returns requests in protected/caller-requests.
func ListPublishedRequests(dataDir string, opts VerifyRequestOptions) ([]StagedRequest, error) {
	items, err := listDirRequests(CallerRequestsDir(dataDir))
	if err != nil {
		return nil, err
	}
	for i := range items {
		req, err := VerifyRequestForNode(items[i].Raw, opts)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", items[i].Name, err)
		}
		items[i].Request = req
	}
	return items, nil
}

// RequestOptions configures caller request creation or re-emission.
type RequestOptions struct {
	DataDir       string
	NodeID        string
	NodeKey       ed25519.PrivateKey
	Roster        *roster.Roster
	Agent         string
	RuleID        string
	Reason        string
	Domain        string
	Now           time.Time
	AfterInit     bool
	DiscardStaged bool
}

// RequestResult reports the published request or discarded staged key.
type RequestResult struct {
	Request           *Request
	Raw               []byte
	Digest            string
	CallerFingerprint string
	RequestPath       string
	Reused            bool
	Discarded         bool
	RetiredPath       string
}

func (o *RequestOptions) now() time.Time {
	if o.Now.IsZero() {
		return time.Now().UTC()
	}
	return o.Now.UTC()
}

func verifyRosterHosting(r *roster.Roster, nodeID, agent string) error {
	if r == nil {
		return fmt.Errorf("%w: authenticated roster is required", ErrInvalidRequest)
	}
	node, ok := r.Lookup(nodeID)
	if !ok {
		return fmt.Errorf("%w: node %q is not in the authenticated roster", ErrInvalidRequest, nodeID)
	}
	if !node.HasAgent(agent) {
		return fmt.Errorf("%w: agent %q is not hosted by node %q in the authenticated roster", ErrInvalidRequest, agent, nodeID)
	}
	return nil
}

// RunRequest creates or re-emits a caller request (section 6.1). With
// DiscardStaged it retires an unused staged .next key and its staged requests.
func RunRequest(opts RequestOptions) (*RequestResult, error) {
	if opts.DataDir == "" || !identity.ValidNodeID(opts.NodeID) || len(opts.NodeKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: data dir, node id and node key are required", ErrInvalidRequest)
	}
	if !identity.ValidAgentName(opts.Agent) {
		return nil, fmt.Errorf("%w: invalid agent %q", ErrInvalidRequest, opts.Agent)
	}
	if !delegationadminaudit.ValidReason(opts.Reason) {
		return nil, fmt.Errorf("%w: --reason must match [a-z0-9_]{1,64}", ErrInvalidRequest)
	}
	if err := verifyRosterHosting(opts.Roster, opts.NodeID, opts.Agent); err != nil {
		return nil, err
	}
	if opts.Roster != nil {
		if node, ok := opts.Roster.Lookup(opts.NodeID); ok {
			if node.SignKey != identity.SignKeyString(opts.NodeKey.Public().(ed25519.PublicKey)) {
				return nil, fmt.Errorf("%w: node key does not match the authenticated roster", ErrInvalidRequest)
			}
		}
	}
	if opts.DiscardStaged {
		return discardStaged(&opts)
	}
	pendingActivation, perr := pendingActivationForAgent(opts.DataDir, opts.NodeKey, opts.Agent)
	if perr != nil {
		return nil, perr
	}
	if pendingActivation != nil {
		return nil, fmt.Errorf("%w: caller activation for agent %q (caller %s, pending %s) is incomplete; run `a2a protected caller activate --approval <approval> --reason <reason>` to resume",
			ErrAdminOperationIncomplete, opts.Agent, pendingActivation.Record.Locator.Fingerprint, pendingActivation.Record.EventID)
	}
	if !validRuleID(opts.RuleID) {
		return nil, fmt.Errorf("%w: valid --rule is required", ErrInvalidRequest)
	}
	priv, _, err := loadOrCreateStagedKey(opts.DataDir, opts.Agent)
	if err != nil {
		return nil, err
	}
	// Reconcile staged or published requests left behind for a key that was
	// already retired (for example by an interrupted legacy discard). Only
	// requests whose exact caller_key matches a retired key for this agent are
	// removed; malformed and unrelated requests are preserved.
	legacyGroups, _, lerr := collectDiscardRequests(&opts, "")
	if lerr != nil {
		return nil, lerr
	}
	if err := removeDiscardRequestGroups(legacyGroups); err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	callerKey := identity.SignKeyString(pub)
	fp := identity.Fingerprint(pub)
	now := opts.now()
	nodePub := opts.NodeKey.Public().(ed25519.PublicKey)
	verifyOpts := VerifyRequestOptions{NodeID: opts.NodeID, NodeKey: opts.NodeKey, Roster: opts.Roster, Now: now}

	// Re-emit a published, unexpired request for this key.
	for _, dir := range []string{StagingDir(opts.DataDir), CallerRequestsDir(opts.DataDir)} {
		items, lerr := listDirRequests(dir)
		if lerr != nil {
			continue
		}
		for i := range items {
			req, verr := VerifyRequestForNode(items[i].Raw, verifyOpts)
			if verr != nil {
				continue
			}
			if req.SubjectNode != opts.NodeID || req.Agent != opts.Agent || req.RuleID != opts.RuleID || req.CallerKey != callerKey {
				continue
			}
			exp, _ := req.expiresAt()
			if !now.Before(exp) {
				continue
			}
			return &RequestResult{Request: req, Raw: items[i].Raw, Digest: items[i].Digest, CallerFingerprint: fp, RequestPath: items[i].Path, Reused: true}, nil
		}
	}

	targetDir := StagingDir(opts.DataDir)
	if opts.AfterInit {
		targetDir = CallerRequestsDir(opts.DataDir)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return nil, err
	}
	// Remove expired staged requests for this same key/rule/agent so init is
	// not blocked by an old expired challenge.
	if staged, lerr := listDirRequests(StagingDir(opts.DataDir)); lerr == nil {
		for i := range staged {
			req, verr := VerifyRequestForNode(staged[i].Raw, VerifyRequestOptions{NodeID: opts.NodeID, NodeKey: opts.NodeKey, Roster: opts.Roster, Now: now})
			if verr == nil && req.SubjectNode == opts.NodeID && req.Agent == opts.Agent &&
				req.RuleID == opts.RuleID && req.CallerKey == callerKey {
				if exp, eerr := req.expiresAt(); eerr != nil || !now.Before(exp) {
					_ = os.Remove(staged[i].Path)
					_, _ = fsutil.SyncDir(StagingDir(opts.DataDir))
				}
			}
		}
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return nil, err
	}
	domain := strings.TrimSpace(opts.Domain)
	if domain == "" {
		domain = DefaultDomain
	}
	req := &Request{
		V: 1, Type: RequestType, Domain: domain, SubjectNode: opts.NodeID,
		Agent: opts.Agent, CallerKey: callerKey, RuleID: opts.RuleID,
		Challenge: hex.EncodeToString(challenge), ChallengeID: ids.UUIDv7(),
		ExpiresAt: ids.Format(now.Add(ChallengeLifetime)),
	}
	raw, err := SignRequest(req, priv, opts.NodeKey)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(targetDir, req.ChallengeID+".json")
	if _, err := secretfile.Write(path, raw, 0o600, secretfile.Key); err != nil {
		return nil, err
	}
	if faultAfterRequestWrite != nil {
		if ferr := faultAfterRequestWrite(); ferr != nil {
			return nil, ferr
		}
	}
	_ = nodePub
	return &RequestResult{Request: req, Raw: raw, Digest: digestBytes(raw), CallerFingerprint: fp, RequestPath: path}, nil
}

// pendingActivationForAgent returns the pending activation record for agent,
// if any. Caller staging must not create or renew a .next key while an
// activation for the same agent still has to be finished.
func pendingActivationForAgent(dataDir string, nodeKey ed25519.PrivateKey, agent string) (*delegationwriteahead.Pending, error) {
	pending, err := delegationwriteahead.ReadAll(dataDir, nodeKey)
	if err != nil {
		return nil, err
	}
	for i := range pending {
		p := &pending[i]
		if p.Record.Locator.Type != delegationwriteahead.LocatorActivation {
			continue
		}
		for _, ev := range pendingEvents([]delegationwriteahead.Pending{*p}) {
			if ev.Event != nil && ev.Event.SubjectAgent == agent {
				return p, nil
			}
		}
	}
	return nil, nil
}

func checkDiscardable(opts *RequestOptions, fp string) error {
	if _, err := os.Lstat(ActivationRecordPath(opts.DataDir, fp)); err == nil {
		return fmt.Errorf("%w: staged caller key %s is already activated", ErrStagedConflict, fp)
	} else if !os.IsNotExist(err) {
		return err
	}
	// Refuse to discard a key that belongs to a pending activation. Pending
	// state must be read completely: an unreadable or corrupt pending record
	// fails closed before any mutation.
	pending, perr := delegationwriteahead.ReadAll(opts.DataDir, opts.NodeKey)
	if perr != nil {
		return perr
	}
	for _, p := range pending {
		if p.Record.Locator.Type == "activation" && p.Record.Locator.Fingerprint == fp {
			return fmt.Errorf("%w: staged caller key %s has a pending activation", ErrStagedConflict, fp)
		}
	}
	return nil
}

type discardRequestGroup struct {
	dir   string
	paths []string
}

type discardTarget struct {
	callerKey   string
	fp          string
	retiredPath string
}

type retiredLookup struct {
	path string
	fp   string
	ok   bool
	err  error
}

// exactRetiredKey reports whether callerKey's retired key file exists and
// contains exactly that key. Malformed or unrelated retired files are not
// treated as a match.
func exactRetiredKey(dataDir, callerKey string) (string, string, bool, error) {
	pub, err := identity.ParseSignKey(callerKey)
	if err != nil {
		return "", "", false, nil
	}
	fp := identity.Fingerprint(pub)
	retired := RetiredKeyPath(dataDir, fp)
	priv, err := loadProtectedKey(retired)
	if err != nil {
		if os.IsNotExist(err) {
			return "", "", false, nil
		}
		return "", "", false, err
	}
	if identity.SignKeyString(priv.Public().(ed25519.PublicKey)) != callerKey {
		return "", "", false, nil
	}
	return retired, fp, true, nil
}

// collectDiscardRequests lists both request directories before any mutation.
// It selects verified requests for opts.Agent whose caller_key is currentKey
// (when set) or exactly matches a retired key. Malformed and unrelated
// requests are skipped and preserved.
func collectDiscardRequests(opts *RequestOptions, currentKey string) ([]discardRequestGroup, []discardTarget, error) {
	var groups []discardRequestGroup
	var targets []discardTarget
	cache := map[string]retiredLookup{}
	for _, dir := range []string{StagingDir(opts.DataDir), CallerRequestsDir(opts.DataDir)} {
		items, err := listDirRequests(dir)
		if err != nil {
			return nil, nil, err
		}
		var paths []string
		for i := range items {
			req, verr := VerifyRequestForNode(items[i].Raw, VerifyRequestOptions{
				NodeID: opts.NodeID, NodeKey: opts.NodeKey, Roster: opts.Roster, Now: opts.now(),
			})
			if verr != nil {
				continue
			}
			if req.Agent != opts.Agent {
				continue
			}
			if currentKey == "" || req.CallerKey != currentKey {
				res, ok := cache[req.CallerKey]
				if !ok {
					retired, fp, found, lerr := exactRetiredKey(opts.DataDir, req.CallerKey)
					res = retiredLookup{path: retired, fp: fp, ok: found, err: lerr}
					cache[req.CallerKey] = res
				}
				if res.err != nil {
					return nil, nil, res.err
				}
				if !res.ok {
					continue
				}
				found := false
				for _, t := range targets {
					if t.fp == res.fp {
						found = true
						break
					}
				}
				if !found {
					targets = append(targets, discardTarget{callerKey: req.CallerKey, fp: res.fp, retiredPath: res.path})
				}
			}
			paths = append(paths, items[i].Path)
		}
		if len(paths) > 0 {
			groups = append(groups, discardRequestGroup{dir: dir, paths: paths})
		}
	}
	return groups, targets, nil
}

func removeDiscardRequestGroups(groups []discardRequestGroup) error {
	for _, g := range groups {
		removed := false
		for _, p := range g.paths {
			if rerr := os.Remove(p); rerr != nil {
				if os.IsNotExist(rerr) {
					continue
				}
				return rerr
			}
			removed = true
		}
		if !removed {
			continue
		}
		if _, serr := fsutil.SyncDir(g.dir); serr != nil {
			return serr
		}
		if faultAfterDiscardRequestRemoval != nil {
			if ferr := faultAfterDiscardRequestRemoval(); ferr != nil {
				return ferr
			}
		}
	}
	return nil
}

func removeMatchingNextPub(opts *RequestOptions, pubPath, callerKey string) error {
	raw, rerr := os.ReadFile(pubPath)
	if os.IsNotExist(rerr) {
		return nil
	}
	if rerr != nil {
		return rerr
	}
	pub, perr := identity.ParseSignKey(strings.TrimSpace(string(raw)))
	if perr != nil || identity.SignKeyString(pub) != callerKey {
		// Malformed or unrelated public keys are preserved.
		return nil
	}
	if rerr := os.Remove(pubPath); rerr != nil && !os.IsNotExist(rerr) {
		return rerr
	}
	if _, serr := fsutil.SyncDir(keysDir(opts.DataDir)); serr != nil {
		return serr
	}
	if faultAfterDiscardPublicRemoval != nil {
		if ferr := faultAfterDiscardPublicRemoval(); ferr != nil {
			return ferr
		}
	}
	return nil
}

func discardMissingStagedKey(opts *RequestOptions, pubPath string) (*RequestResult, error) {
	pubKey := ""
	raw, rerr := os.ReadFile(pubPath)
	if rerr == nil {
		if p, perr := identity.ParseSignKey(strings.TrimSpace(string(raw))); perr == nil {
			pubKey = identity.SignKeyString(p)
		}
	} else if !os.IsNotExist(rerr) {
		return nil, rerr
	}

	groups, targets, err := collectDiscardRequests(opts, "")
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 && len(targets) == 0 {
		// Nothing staged for this agent remains with durable evidence. Retired
		// keys live in a shared directory without agent attribution, and a
		// .next.pub's content alone does not establish ownership, so preserve
		// any unrelated .next.pub and do not claim a fingerprint or retirement
		// path.
		return &RequestResult{Discarded: true}, nil
	}
	// Only attribute a retired key (and only remove the .next.pub) when a
	// verified staged or published request for this agent names that exact
	// retired key and the .next.pub matches it.
	pubTarget := -1
	if pubKey != "" {
		for i, t := range targets {
			if t.callerKey == pubKey {
				pubTarget = i
				break
			}
		}
	}
	for _, t := range targets {
		if err := checkDiscardable(opts, t.fp); err != nil {
			return nil, err
		}
	}
	// Remove the verified matching staged public key before the supporting
	// requests: the requests are the attribution evidence that lets a retry
	// identify and remove this public key, so removing them first would leave
	// an orphan that later requests refuse (ErrStagedConflict).
	resultFP, resultRetired := "", ""
	if len(targets) > 0 {
		resultFP, resultRetired = targets[0].fp, targets[0].retiredPath
	}
	if pubTarget >= 0 {
		if err := removeMatchingNextPub(opts, pubPath, targets[pubTarget].callerKey); err != nil {
			return nil, err
		}
		resultFP, resultRetired = targets[pubTarget].fp, targets[pubTarget].retiredPath
	}
	if err := removeDiscardRequestGroups(groups); err != nil {
		return nil, err
	}
	return &RequestResult{CallerFingerprint: resultFP, Discarded: true, RetiredPath: resultRetired}, nil
}

func discardStaged(opts *RequestOptions) (*RequestResult, error) {
	nextPath := CallerNextKeyPath(opts.DataDir, opts.Agent)
	pubPath := CallerNextPubPath(opts.DataDir, opts.Agent)
	priv, err := loadProtectedKey(nextPath)
	if err != nil {
		if os.IsNotExist(err) {
			return discardMissingStagedKey(opts, pubPath)
		}
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	fp := identity.Fingerprint(pub)
	callerKey := identity.SignKeyString(pub)
	if err := checkDiscardable(opts, fp); err != nil {
		return nil, err
	}
	retired := RetiredKeyPath(opts.DataDir, fp)
	if _, lerr := os.Lstat(retired); lerr == nil {
		return nil, fmt.Errorf("%w: retired key path %s already exists", ErrStagedConflict, retired)
	} else if !os.IsNotExist(lerr) {
		return nil, lerr
	}
	// Safe ordering: remove and durably sync matching requests first, then
	// remove and sync the matching staged public key, then retire the staged
	// private key. A crash at any boundary leaves enough state for an
	// idempotent retry.
	groups, _, cerr := collectDiscardRequests(opts, callerKey)
	if cerr != nil {
		return nil, cerr
	}
	if err := removeDiscardRequestGroups(groups); err != nil {
		return nil, err
	}
	if err := removeMatchingNextPub(opts, pubPath, callerKey); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(retiredDir(opts.DataDir), 0o700); err != nil {
		return nil, err
	}
	if _, lerr := os.Lstat(retired); lerr == nil {
		return nil, fmt.Errorf("%w: retired key path %s already exists", ErrStagedConflict, retired)
	} else if !os.IsNotExist(lerr) {
		return nil, lerr
	}
	if err := os.Rename(nextPath, retired); err != nil {
		return nil, err
	}
	if _, err := fsutil.SyncDir(keysDir(opts.DataDir)); err != nil {
		return nil, err
	}
	if _, err := fsutil.SyncDir(retiredDir(opts.DataDir)); err != nil {
		return nil, err
	}
	if faultAfterDiscardRetirement != nil {
		if ferr := faultAfterDiscardRetirement(); ferr != nil {
			return nil, ferr
		}
	}
	return &RequestResult{CallerFingerprint: fp, Discarded: true, RetiredPath: retired}, nil
}
