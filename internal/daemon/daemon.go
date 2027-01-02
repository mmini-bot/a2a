// Package daemon is the resident service: it owns the single-instance lock and
// runs the peer listener, the per-peer sync loops, the prober, the sweeper,
// the roster carrier and the local API.
package daemon

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegation"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationcapability"
	"github.com/mmini-bot/a2a/internal/delegationchallenge"
	"github.com/mmini-bot/a2a/internal/delegationcheck"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/enckeys"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/hub"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/pairmode"
	"github.com/mmini-bot/a2a/internal/peerview"
	"github.com/mmini-bot/a2a/internal/policy"
	"github.com/mmini-bot/a2a/internal/probe"
	"github.com/mmini-bot/a2a/internal/publicgateway"
	"github.com/mmini-bot/a2a/internal/quota"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/service"
	"github.com/mmini-bot/a2a/internal/store"
)

// ErrConfig marks errors after which the service unit must not restart the
// daemon (exit 78, SPEC 9).
var ErrConfig = errors.New("configuration error")

// FaultDropSyncResponse is a test-only fault: the listener drops this many
// sync responses after committing their envelopes (used by T6).
const FaultDropSyncResponse = "A2A_FAULT_DROP_SYNC_RESPONSE"

// FaultThirdParty is a test-only fault (T5 negative control): with "1", the
// daemon opens one real TCP connection to FaultThirdPartyAddr shortly after
// first contact and closes it. The dial bypasses the connection tracker on
// purpose, like a rogue code path would; only a packet capture or the far end
// can see it.
const (
	FaultThirdParty     = "A2A_FAULT_THIRD_PARTY"
	FaultThirdPartyAddr = "A2A_FAULT_THIRD_PARTY_ADDR"
)

func (n *Node) armThirdPartyFault() {
	if os.Getenv(FaultThirdParty) != "1" {
		return
	}
	addr := os.Getenv(FaultThirdPartyAddr)
	if addr == "" {
		n.log.Warn("test fault requested without an address; ignored", "fault", "third_party_connection", "need", FaultThirdPartyAddr)
		return
	}
	n.log.Warn("test fault armed", "fault", "third_party_connection", "addr", addr)
	n.goLoop(func(ctx context.Context) {
		if !sleepUntil(ctx, n.firstAt.Add(time.Second)) {
			return
		}
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			n.log.Warn("FAULT: third-party connection failed", "remote", addr, "err", err.Error())
			return
		}
		n.log.Warn("FAULT: third-party connection", "local", c.LocalAddr().String(), "remote", c.RemoteAddr().String())
		c.Close()
	})
}

// Node is one running daemon.
type Node struct {
	dataDir                    string
	version                    string
	cfg                        *config.Config
	keys                       *identity.Keys
	protection                 *runtimeProtection
	delegationPolicy           *delegationpolicy.Policy
	delegationMode             delegationprovisioning.Mode
	delegationProfile          string
	delegationContainedRule    string
	delegationRoles            []delegationprovisioning.Role
	capabilities               delegationcapability.Cache
	delegationStatus           DelegationStatusAuthority
	statusSigningKey           ed25519.PrivateKey
	issuerSigningKey           ed25519.PrivateKey
	delegationIssuance         *delegationissuance.Store
	delegationIntents          *delegationintents.Manager
	issuanceRule               *delegationpolicy.Rule
	delegationAudit            *delegationaudit.Stream
	delegationAvailability     *delegationavailability.Store
	delegationAdmission        *delegationadmission.Store
	delegationChallenges       *delegationchallenge.Manager
	delegationClock            *delegationclock.Monitor
	delegationClockOrigin      time.Time
	delegationClockUncertainty time.Duration
	statusRulePolicyAllowed    bool
	statusAPIMu                sync.Mutex // Keep local mutations and multi-read summaries consistent.
	delegationAuthMu           sync.Mutex // Serialize roster installation with delegation authorization checks and commits.
	authorityOnce              sync.Once
	authoritySem               chan struct{} // Protect borrowed answers until copied.
	rs                         *roster.Store
	st                         *store.Store
	log                        *slog.Logger
	verifier                   *auth.Verifier
	// agents holds the local API's bearer tokens, each scoped to one agent
	// (step one of the host-signature work; see internal/agenttok).
	agents *agenttok.Store
	start  time.Time
	// selfStarted is this process's start time, reported with every local API
	// response so a reader can tell which process answered.
	selfStarted string
	// stopFn is the run loop's own cancel function, so the local API can ask
	// for the orderly stop a signal asks for. It is set before either listener
	// serves and never changed after (batch thirty-two).
	stopFn      func()
	stopOnce    sync.Once
	firstAt     time.Time // first contact after start-up (random 0-30 s)
	incarnation string
	// delegations is the append-only accounting of Keeper grants and the
	// re-delegations that rest on them (SPEC 7). The routing policy that would
	// call it is not built; the accounting, its refusals and their audit are.
	delegations *delegation.Ledger
	// policy is this node's answer to an access.request (SPEC 7). It is nil when
	// the operator has not written a policy file, and a nil policy means this node
	// answers no access request at all - not that it answers "grant". Defaulting
	// the other way would make a missing file the most permissive setting.
	policy *policy.File
	// agentKeys are the per-agent signing keys this host holds (batch
	// nineteen, part B), loaded from keys/agent-<agent>.ed25519 and cached.
	// agentKeyErrs remembers, per agent, a key that exists but cannot be bound
	// to it: that agent cannot be signed for at all, and the host key is not
	// used in its place (batch twenty, item 6).
	agentKeyMu   sync.Mutex
	agentKeys    map[string]*identity.AgentKey
	agentKeyErrs map[string]error
	// enc is the encryption-key history: the current key plus the retired ones
	// a queued ciphertext may still name (SPEC 5, review finding 20).
	enc *enckeys.History
	// quota is the per-sender request budget of the peer listener. It is read
	// from the signed roster (limits), defaulting to 50/s burst 200.
	quota           *quota.Limiter
	quotaOnce       sync.Once
	outSem          chan struct{}
	inSem           chan struct{}
	acceptMu        sync.Mutex
	repairMu        sync.Mutex
	receiptWarnMu   sync.Mutex
	receiptWarnSeen map[string]struct{}
	faultDrop       atomic.Int64
	fatal           chan error
	conns           *connTracker
	blobs           *blobState
	xlog            *exchangeLog
	// probes tallies the first probe of each peer after start-up, to print one
	// diagnostic when every one of them fails (see firstProbeResult).
	probes *probeWatch
	// inboxWake wakes the local API's long polls when an inbox row is
	// committed (internal/daemon/inboxwait.go). Zero value is usable.
	inboxWake inboxWake
	// l3 is this node's L3 allow-lists (ARCH-342). Both default empty, which
	// refuses every L3 send: the operator opts in.
	l3 l3Policy
	// attach holds the resolved A2A_ATTACH_ROOT roots for operator path
	// attachments. Empty means path attachments are disabled.
	attach attachPolicy
	// hub is set only when this node is the configured hub. Relay defaults off,
	// and a node that is not the hub leaves this nil.
	hub *hub.Mailbox
	// hubDrain refuses new deposits while existing mail is fetched/acked or
	// expires. hubRetired means the empty mailbox directory was removed.
	// Both are operator-controlled through the local API, guarded by mu and
	// persisted in state/relay-control.json, so a restart re-applies them.
	hubDrain   bool
	hubRetired bool
	// relayCtlMu serializes operator control changes and their durable write,
	// so an older snapshot cannot overwrite a newer drain/retire state on disk.
	relayCtlMu sync.Mutex
	// relayControlWrite is a test seam for the control-state writer; nil uses
	// fsutil.WriteJSONAtomic.
	relayControlWrite func(path string, st relayControlState) error
	// creds holds scoped credentials this node issued for other nodes' agents.
	// It is separate from the vault grant store.
	creds *credential.Store
	// gw is the legacy google_a2a gateway. Nil unless google_a2a.listen is set.
	gw *http.Server
	// pubGwMu guards pubGwStatus (the safe last-evaluated public_gateway
	// state) and pubGwRT (the running optional public gateway runtime).
	pubGwMu     sync.Mutex
	pubGwStatus PublicGatewayStatus
	pubGwRT     *publicGatewayRuntime
	// Native outbox queue admission shared by direct/local sends and gateway
	// submissions. Guarded by outboxQueueMu.
	outboxQueueMu       sync.Mutex
	outboxQueue         *publicgateway.QueueAdmission
	outboxQueueTokens   map[string]string
	outboxPendingTokens map[string]*publicgateway.PendingReservation
	outboxQueueCapacity int
	// lastSweep is the previous sweeper tick, used to notice a wake from sleep
	// in this same process.
	lastSweep time.Time

	ctx   context.Context
	wg    sync.WaitGroup
	mu    sync.Mutex
	peers map[string]*peer
	// rotation is the encryption-key rotation the roster has not caught up
	// with, reported in the status output (SPEC 9). Guarded by mu.
	rotation *localapi.RotationPending
}

type peer struct {
	id     string
	wake   chan struct{}
	syncMu sync.Mutex
	cancel context.CancelFunc
	client *http.Client
	pin    string

	// guarded by Node.mu
	lastDialOK, lastDialFail, lastContact, lastSync time.Time
	lastRefused                                     time.Time // an endpoint answered but its service said no
	lastErr                                         string
	lastErrKind                                     string // kindUnreachable or kindRefused (endpoints.go)
	denied                                          bool   // auth/config denial; wait for a roster change
	deniedSeq                                       uint64 // roster seq when the denial was recorded
	deniedReason                                    string
	eps                                             map[string]*endpointState
	evKey                                           string // endpoint set the dial evidence belongs to
	evKeySet                                        bool
	failures                                        int
	notBefore                                       time.Time
	firstContactDone, firstSyncDone                 bool
	mode                                            pairmode.Mode
	modeReason                                      string
	modeSince                                       time.Time
	pendingAcks                                     []store.Answer
	peerRosterSeq                                   uint64
	// Quota refusals for this sender: a cheap in-memory count reported in
	// `a2a peers`, and the bookkeeping that keeps the audit trail to at most
	// one line per sender per minute (SPEC 3).
	quotaRefused     int64
	quotaLastRefused time.Time
	quotaAuditAt     time.Time
	quotaSinceAudit  int64
	// Received mail from this sender (batch thirty-six). lastRx records when and
	// how we accepted the newest envelope from this peer. msgsRx
	// counts those acceptances since this daemon started. noteRx is the only
	// writer; lastRx starts from the inbox rows (peerview.LastRx).
	lastRx peerview.Reception
	msgsRx int64
}

func cfgErr(err error) error { return fmt.Errorf("%w: %w", ErrConfig, err) }

// IsConfigRefusal reports whether err is a configuration error the supervisor
// must not restart. Lock contention is a configuration error in the broad
// sense (this process cannot run here) but not a refused configuration: nothing
// is wrong with the files, and the lock and readiness file belong to the
// daemon that is running. The CLI's exit classification and the daemon's
// refusal-recording predicate both use this one predicate.
func IsConfigRefusal(err error) bool {
	return err != nil && errors.Is(err, ErrConfig) && !errors.Is(err, config.ErrLocked)
}

// Run starts the daemon for dataDir and blocks until ctx is cancelled (nil
// return, exit 0) or a fatal condition (ErrConfig-wrapped, exit 78).
//
// A configuration refusal is terminal for the supervisor, and telling it so is
// the daemon's job on macOS: launchd cannot skip an exit status, so the restart
// marker the unit watches is removed here, before the process exits 78, and
// the reason is recorded where `service status` can read it (batch
// twenty-nine, item 1). A start that failed because another daemon holds the
// lock is not a refusal: nothing is wrong with the configuration, and the
// marker, ready.json and refusal record belong to the daemon that is running.
func Run(ctx context.Context, dataDir, version string, stderr io.Writer) error {
	return RunWithReady(ctx, dataDir, version, stderr, nil)
}

// RunWithReady is Run with a readiness callback: ready is called once, after
// both listeners are bound and the start records are published, and not at all
// if the start never gets there. It is what a supervisor needs to be told
// "running" about the node and not about a process that is still loading
// (batch thirty's service mode; `a2a daemon` passes nil and behaves exactly as
// before).
func RunWithReady(ctx context.Context, dataDir, version string, stderr io.Writer, ready func()) error {
	var served bool
	err := run(ctx, dataDir, version, stderr, &served, ready)
	if shouldRecordRefusal(err, served) {
		recordConfigRefusal(dataDir, err)
	}
	return err
}

// shouldRecordRefusal says whether an error ends the unit's configuration or
// only its run. Three cases are not a refusal:
//
//   - no error (a requested stop);
//   - the start had already published itself and was serving: a fatal after
//     that is a crash, and a crash is what the supervisor must restart. The
//     marker stays, and no reason is invented for a stop that was not a
//     decision;
//   - another daemon holds the lock: nothing is wrong with the configuration,
//     and the marker belongs to the daemon that is running.
func shouldRecordRefusal(err error, served bool) bool {
	return !served && IsConfigRefusal(err)
}

// recordConfigRefusal leaves what the operator needs after a refused start, and
// tells launchd not to start it again. Best effort by design: the refusal is
// the answer, and a second failure while reporting it must not replace the
// reason the node did not start.
//
// ready.json and config_refusal.json belong to the process that holds the
// exclusive daemon lock. Configuration validation runs before lock acquisition,
// so a refused start proves ownership before touching either file: if another
// daemon holds the lock, this process leaves its ready.json, refusal record
// and restart marker exactly as they are.
func recordConfigRefusal(dataDir string, err error) {
	lock, ok := acquireOwnershipLock(dataDir)
	if !ok {
		return
	}
	defer lock.Release()
	reason := strings.TrimSpace(strings.TrimPrefix(err.Error(), ErrConfig.Error()+": "))
	// A refused start is not ready: remove any stale readiness file left by an
	// earlier crashed process before recording the reason.
	_ = os.Remove(ReadyPath(dataDir))
	if werr := service.WriteConfigRefusal(dataDir, service.ConfigRefusal{
		At:     time.Now().UTC().Format(time.RFC3339),
		PID:    os.Getpid(),
		Exit:   service.ExitConfigError,
		Reason: reason,
	}); werr != nil {
		fmt.Fprintf(os.Stderr, "the configuration refusal could not be recorded: %v\n", werr)
	}
	if rerr := service.RemoveRunMarker(dataDir); rerr != nil {
		fmt.Fprintf(os.Stderr, "the restart marker could not be removed; the supervisor may restart a refused unit: %v\n", rerr)
	}
}

// acquireOwnershipLock takes run/daemon.lock without waiting. It is how a start
// that refused before the normal lock acquisition proves it may mutate the
// daemon-owned readiness/refusal files. ErrLocked means another daemon owns
// them and the caller must leave them alone.
func acquireOwnershipLock(dataDir string) (*config.Lock, bool) {
	if err := os.MkdirAll(filepath.Join(dataDir, "run"), 0o700); err != nil {
		return nil, false
	}
	lock, err := config.AcquireLock(filepath.Join(dataDir, "run", "daemon.lock"))
	if err != nil {
		return nil, false
	}
	return lock, true
}

// updateServiceRefusal records how the supervisor was told about a refusal.
// It holds the daemon lock for the mutation, so a refused second start cannot
// overwrite a running daemon's refusal record (or touch its readiness files).
func updateServiceRefusal(dataDir, serviceName string, code int, loop string) error {
	lock, ok := acquireOwnershipLock(dataDir)
	if !ok {
		return fmt.Errorf("another a2a daemon owns this data directory: refusal record left untouched")
	}
	defer lock.Release()
	return service.SetRefusalService(dataDir, serviceName, code, loop)
}

func run(ctx context.Context, dataDir, version string, stderr io.Writer, served *bool, ready func()) error {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return cfgErr(err)
	}
	if err := config.CheckLocal(dataDir, cfg); err != nil {
		return cfgErr(err)
	}
	if err := validateOptionalConfig(cfg); err != nil {
		return cfgErr(err)
	}
	// run/ is the one directory a start has to write before anything else: it
	// holds the lock, the local API address and the run record. `a2a init`
	// creates it, but a data directory restored from a backup, or one whose
	// run/ was removed because a previous daemon would not stop, does not have
	// it - and a start there used to die taking the lock, before the run
	// record this batch is about could be written. Create it first (batch
	// twenty-eight).
	if err := os.MkdirAll(filepath.Join(dataDir, "run"), 0o700); err != nil {
		return cfgErr(fmt.Errorf("run directory: %w", err))
	}
	lock, err := config.AcquireLock(filepath.Join(dataDir, "run", "daemon.lock"))
	if err != nil {
		// Lock contention is not a refused configuration: the running daemon
		// keeps ownership of ready.json, config_refusal.json and the marker,
		// and the CLI must not classify this as exit 78.
		return fmt.Errorf("data-directory lock: %w", err)
	}
	defer lock.Release()

	lf, err := os.OpenFile(filepath.Join(dataDir, "log", "a2a.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return cfgErr(err)
	}
	defer lf.Close()
	logger := slog.New(slog.NewJSONHandler(io.MultiWriter(lf, stderr), &slog.HandlerOptions{Level: slog.LevelDebug}))

	keys, err := identity.Load(dataDir)
	if err != nil {
		return cfgErr(fmt.Errorf("keys: %w", err))
	}
	startupState, err := prepareDelegationProvisioning(dataDir, cfg, keys, logger)
	if err != nil {
		return cfgErr(err)
	}
	var protection *runtimeProtection
	var delegationStore *delegationpolicy.Policy
	if startupState.Mode != delegationprovisioning.ModeRetired {
		protection, err = loadProtection(dataDir, cfg, keys)
		if err != nil {
			return cfgErr(fmt.Errorf("protection: %w", err))
		}
		delegationStore, err = loadDelegationPolicy(dataDir, cfg, keys)
		if err != nil {
			return cfgErr(fmt.Errorf("delegation policy: %w", err))
		}
	}
	enc, err := enckeys.Open(dataDir, keys.Enc)
	if err != nil {
		return cfgErr(fmt.Errorf("encryption key history: %w", err))
	}
	for _, pr := range enc.Problems() {
		logger.Error("a retained encryption key could not be read; it is kept on disk and is not resolvable", "problem", pr)
	}
	if ret := enc.Retained(); len(ret) > 0 {
		logger.Info("retained encryption keys", "count", len(ret), "oldest_retired", ret[0].RetiredAt.Format(time.RFC3339))
	}
	keyring, err := cfg.Keyring()
	if err != nil {
		return cfgErr(fmt.Errorf("pinned roster keys: %w", err))
	}
	// A rotation that was declared more than its window ago and never
	// completed is a refused start: the key it replaces may no longer sign a
	// roster that becomes current, so the node would be running on a promise
	// (a successor nobody installed) rather than on a key it can rotate to.
	if err := keyring.SuccessorWindowProblem(); err != nil {
		return cfgErr(err)
	}
	rs, err := roster.OpenStore(dataDir, keyring)
	if err != nil {
		return cfgErr(err)
	}
	if err := checkDelegationRosterBinding(dataDir, cfg, keys, rs, delegationStore); err != nil {
		return cfgErr(err)
	}
	st, err := store.Open(dataDir)
	if err != nil {
		return cfgErr(fmt.Errorf("store: %w", err))
	}
	// A crash between the claim write and the row write of one commit leaves
	// a claim with no row. It is harmless at use, but tidy it up now.
	for _, pr := range st.Problems() {
		logger.Error("a state file could not be read; it was skipped and is kept on disk", "problem", pr)
	}
	for _, w := range st.Warnings() {
		logger.Warn("durability journal", "warning", w)
	}
	if removed := st.RepairClaims(time.Now()); removed > 0 {
		logger.Warn("removed idempotency claims whose message was never stored", "count", removed)
	}
	// Replay protection that survives a restart: nonces accepted by an earlier
	// run are loaded here, before the peer listener is started below.
	verifier, err := auth.NewDurableVerifier(cfg.NodeID, filepath.Join(dataDir, "state", "nonces"))
	if err != nil {
		return cfgErr(fmt.Errorf("replay protection state: %w", err))
	}
	agents, err := agenttok.Open(dataDir)
	if err != nil {
		return cfgErr(fmt.Errorf("agent bearer tokens: %w", err))
	}
	n := &Node{
		dataDir: dataDir, version: version, cfg: cfg, keys: keys, rs: rs, st: st, log: logger, enc: enc, agents: agents,
		protection:              protection,
		delegationPolicy:        delegationStore,
		delegationMode:          startupState.Mode,
		delegationProfile:       startupState.Profile,
		delegationContainedRule: startupState.ContainedRuleID,
		delegationRoles:         startupState.Roles,
		verifier:                verifier, start: time.Now(), incarnation: ids.Random(8),
		outSem: make(chan struct{}, exchange.MaxOutboundSessions), inSem: make(chan struct{}, exchange.MaxInboundSessions),
		fatal: make(chan error, 4), peers: map[string]*peer{}, conns: newConnTracker(),
		blobs: newBlobState(), xlog: newExchangeLog(), probes: &probeWatch{first: map[string]bool{}},
		l3:     nodeL3Policy(logger),
		attach: nodeAttachPolicy(logger),
	}
	n.ensureOutboxQueue()
	n.conns.log = logger
	cs, err := credential.Open(filepath.Join(dataDir, "state", "credentials"))
	if err != nil {
		return cfgErr(fmt.Errorf("credentials: %w", err))
	}
	n.creds = cs
	if cfg.Relay.Enabled && cfg.Relay.Hub == cfg.NodeID {
		if err := n.openHubMailbox(); err != nil {
			return cfgErr(fmt.Errorf("hub mailbox: %w", err))
		}
		if n.hubIsRetired() {
			logger.Warn("this node is the retired hub", "hub", cfg.NodeID,
				"detail", "the mailbox was removed; new deposits stay refused after restart")
		} else {
			logger.Info("this node is the optional hub", "hub", cfg.NodeID,
				"detail", "envelopes are stored sealed and are not decrypted")
			if n.hubDraining() {
				logger.Warn("hub draining resumes after restart: new deposits refused; fetch and ack continue")
			}
		}
	} else if cfg.Relay.Enabled {
		logger.Info("relay enabled", "hub", cfg.Relay.Hub,
			"detail", "this node deposits and fetches sealed envelopes; it does not decrypt them")
	} else {
		logger.Info("relay disabled",
			"detail", "messages stay in this node's outbox; while this process is asleep nobody delivers them")
	}
	if n.blobs.faultChunk >= 0 {
		logger.Warn("test fault armed", "fault", "corrupt_blob_chunk", "chunk", n.blobs.faultChunk)
	}
	if n.blobs.faultShort >= 0 {
		logger.Warn("test fault armed", "fault", "short_blob_chunk", "chunk", n.blobs.faultShort)
	}
	if err := n.openDelegationIntents(); err != nil {
		return cfgErr(err)
	}
	if n.delegationIntents != nil {
		defer n.delegationIntents.Close()
	}
	n.firstAt = n.start.Add(exchange.StartupJitter())
	// A receipt this node recorded as owed but had not yet put in its outbox
	// (the daemon stopped between the two writes) is queued now, before the
	// listener and the API can offer anything new. Promotion is idempotent, so
	// a receipt that was already promoted costs one lookup.
	n.flushReceipts()
	if v, err := strconv.Atoi(os.Getenv(FaultDropSyncResponse)); err == nil && v > 0 {
		n.faultDrop.Store(int64(v))
		logger.Warn("test fault armed", "fault", "drop_sync_response_after_commit", "count", v)
	}
	r, status, err := n.startupRosterAndStatus()
	if err != nil {
		return err
	}
	if status != nil {
		defer status.Close()
		n.delegationStatus = status
	}
	if n.delegationNormalOrUnprovisioned() {
		issuanceStore, rule, err := n.loadDelegationIssuance()
		if err != nil {
			return cfgErr(fmt.Errorf("delegation issuance: %w", err))
		}
		if issuanceStore != nil {
			defer issuanceStore.Close()
			n.delegationIssuance = issuanceStore
			n.issuanceRule = rule
		}
		if err := n.loadDelegationReceiver(); err != nil {
			return cfgErr(fmt.Errorf("delegation receiver: %w", err))
		}
	}
	if n.delegationMode != delegationprovisioning.ModeRetired {
		if err := n.loadDelegationClock(); err != nil {
			return cfgErr(fmt.Errorf("delegation clock: %w", err))
		}
	}
	if n.delegationClock != nil {
		defer n.delegationClock.Close()
	}
	if n.delegationAudit != nil {
		defer n.delegationAudit.Close()
	}
	if n.delegationAvailability != nil {
		defer n.delegationAvailability.Close()
	}
	if n.delegationAdmission != nil {
		defer n.delegationAdmission.Close()
	}
	ledger, err := delegation.Open(dataDir, n.rosterSignKey, func(ev map[string]any) error {
		n.audit(ev)
		return nil
	})
	if err != nil {
		return cfgErr(fmt.Errorf("delegation ledger: %w", err))
	}
	n.delegations = ledger
	// The ledger checks every authorisation against the roster it names, and
	// the roster the node holds now (batch nineteen, item 1).
	ledger.SetRosterFacts(rosterFactsAt{rs: rs})
	// The holder's policy (SPEC 7). A missing file is not an error: a node that
	// answers no access request is a normal node, and slice 1 nodes have no file.
	// A file that exists and cannot be understood IS an error, and it disables
	// grants rather than falling back to something nobody wrote - the node still
	// starts, because refusing to boot over a policy typo would take the whole
	// relay down with it, but it grants nothing and says so.
	if pol, perr := policy.Load(filepath.Join(dataDir, "policy.json")); perr == nil {
		n.policy = pol
		logger.Info("access policy loaded", "datasets", len(pol.Datasets))
	} else if !errors.Is(perr, fs.ErrNotExist) {
		logger.Error("access policy is unusable; this node will answer no access request",
			"path", filepath.Join(dataDir, "policy.json"), "err", perr.Error())
	}
	// A document the journal does not name is not authority (batch twenty,
	// item 1), and a committed document whose file is gone is damage. Both are
	// said out loud at start, not discovered later by an operator who cannot
	// explain a missing authorisation.
	for _, d := range ledger.Uncommitted() {
		logger.Warn("a document in the delegation ledger is not named by the journal: it confers no authority",
			"kind", d.Kind, "file", d.File)
	}
	for _, d := range ledger.Damaged() {
		logger.Error("the delegation ledger is damaged", "kind", d.Kind, "file", d.File, "problem", d.Problem)
	}
	if g := ledger.Grants(); len(g) > 0 {
		logger.Info("delegation ledger loaded", "grants", len(g))
	}
	logger.Info("identity check passed against the roster", "node", cfg.NodeID, "roster_seq", r.Seq,
		"scopes", strings.Join(scopeNames(agents.Scopes()), ","))
	// A roster accepted before the endpoint rule existed may hold an address
	// that is not an https origin. It still loads (so a corrected roster can be
	// installed over it) but such an address is never dialled.
	if err := roster.CheckEndpoints(r); err != nil {
		logger.Warn("the current roster has an address this version will not dial; install a corrected roster", "err", err.Error())
	}
	n.applyRosterBudget(r)
	logger.Info("per-sender request budget", "sender_rps", n.limiter().Limits().Rate, "sender_burst", n.limiter().Limits().Burst,
		"source", map[bool]string{true: "roster limits", false: "default"}[r.Limits != nil])
	logger.Info("current roster", "seq", r.Seq, "roster_v", r.RosterV, "epoch", r.Epoch, "recovery", r.Recovery,
		"signers", strings.Join(r.Signers, ","), "durability", st.Durability())
	if r.RosterV < roster.RosterV2 {
		logger.Warn("the current roster is v1 (one signature): deprecated, and refused once this node holds a v2 roster",
			"seq", r.Seq, "signed_by", strings.Join(r.Signers, ","))
	}
	// Crash recovery: an attempt that was in flight when we stopped is retried.
	for _, o := range st.ListOut(func(o *store.OutRecord) bool {
		return ordinaryOut(o) && o.State == envelope.InFlight
	}) {
		err := st.UpdateOut(o.MsgID, func(o *store.OutRecord) error { o.SetState(envelope.Queued, "daemon restart"); return nil })
		if errors.Is(err, store.ErrNotDurable) {
			logger.Warn("outbox record written, but not proven durable", "msg_id", o.MsgID, "write", "restart requeue", "err", err.Error())
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	n.ctx = ctx
	if n.delegationIntents != nil {
		n.delegationIntents.StartRetryWorker(ctx)
	}
	// The same cancel a SIGTERM and the SCM's Stop control take: one orderly
	// stop path, reachable from a platform that has neither (batch thirty-two).
	n.stopFn = cancel

	// Both listeners are bound before anything says this start succeeded. A
	// bind failure on either leaves the previous start's record - and its
	// "the binary that is running" evidence - exactly where it was, instead of
	// replacing good evidence with a launch that never served (batch
	// twenty-nine, item 5).
	apiLn, apiSrv, err := n.bindLocalAPI()
	if err != nil {
		return cfgErr(err)
	}
	var peerLn net.Listener
	var peerSrv *http.Server
	if cfg.Listen != "" {
		if peerLn, peerSrv, err = n.bindListener(); err != nil {
			apiLn.Close()
			return cfgErr(err)
		}
	}
	// The roster's peer records must exist before the address that lets a
	// client reach this node is published. A send that arrives the instant the
	// address appears is then answered from the roster; without this, a missing
	// peer record made Mode() read "neither side has a listen address" and the
	// caller was told UNROUTABLE about a peer the signed roster gives a
	// listener. The CLI idem test exposed it under load (ARCH-341 S5c).
	n.ensurePeers()

	// The public gateway is evaluated and bound before readiness but never
	// refuses the daemon: invalid configuration, component failure, or a bind
	// failure disables only the gateway and records a safe status (OD-12).
	n.evaluatePublicGateway()

	// The legacy public gateway is bound before the start is published. A bad
	// token file or a busy port is a configuration refusal, not a crash after
	// the node has announced itself. An empty listen address starts nothing.
	if err := n.startGoogleGateway(ctx); err != nil {
		apiLn.Close()
		if peerLn != nil {
			peerLn.Close()
		}
		return cfgErr(fmt.Errorf("public A2A gateway: %w", err))
	}

	// The start record, the run files, the readiness signal and the restart
	// marker are published together, after both binds and before either
	// listener serves.
	n.publishStart(apiLn.Addr(), cfg.Listen, r.Seq)
	if served != nil {
		*served = true
	}
	// The node is serving: a supervisor may be told so now, and not before.
	if ready != nil {
		ready()
	}
	n.serveLocalAPI(apiLn, apiSrv)
	if peerLn != nil {
		n.serveListener(peerLn, peerSrv)
	}
	logger.Info("daemon started", "node", cfg.NodeID, "version", version, "incarnation", n.incarnation,
		"listen", cfg.Listen, "api", cfg.APIAddr, "roster_seq", r.Seq, "first_contact_in", time.Until(n.firstAt).Round(time.Millisecond).String())

	n.goLoop(n.sweeper)
	n.goLoop(n.housekeeping)
	n.goLoop(n.blobLoop)
	n.goLoop(n.pushLoop)
	n.armThirdPartyFault()

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("stop requested")
	case runErr = <-n.fatal:
		logger.Error("fatal", "err", runErr.Error())
		// A fatal after the node was serving is a crash, not a refused
		// configuration: it must not exit 78, so the supervisor restarts it.
		runErr = fmt.Errorf("fatal: %w", runErr)
	}
	cancel()
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	n.stopPublicGateway(sctx)
	apiSrv.Shutdown(sctx)
	if peerSrv != nil {
		peerSrv.Shutdown(sctx)
	}
	if n.gw != nil {
		n.gw.Shutdown(sctx)
	}
	done := make(chan struct{})
	go func() { n.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		logger.Warn("loops did not stop in time")
	}
	// The readiness signal goes first: it says "both listeners are up", and
	// after this point they are not.
	os.Remove(filepath.Join(dataDir, "run", ReadyName))
	// A stop the daemon performed is a decision. Removing the marker is what
	// keeps the supervisor from restarting it (batch twenty-nine, item 1).
	if err := service.RemoveRunMarker(dataDir); err != nil {
		logger.Warn("the restart marker could not be removed; the supervisor may restart a stopped unit", "err", err.Error())
	}
	// The record goes in the order that leaves the checkable one last: if the
	// stop is interrupted, run/instance.json is what remains, and it is the
	// only file that can say whether the daemon that wrote it is gone.
	os.Remove(filepath.Join(dataDir, "run", "data_dir"))
	os.Remove(filepath.Join(dataDir, "run", "instance.json"))
	os.Remove(filepath.Join(dataDir, "run", "api.addr"))
	// A note that a record could not be written describes a run that is over;
	// leaving it would make doctor report every cleanly stopped node as
	// unavailable until its next start.
	service.ClearRunRecordError(dataDir)
	logger.Info("daemon stopped")
	return runErr
}

func (n *Node) goLoop(f func(ctx context.Context)) {
	n.wg.Add(1)
	go func() { defer n.wg.Done(); f(n.ctx) }()
}

// warn logs through the node's logger when it has one. A Node built directly
// (tests, tools) has none, and a problem writing a run file is not a reason to
// panic a node that is otherwise serving.
func (n *Node) warn(msg string, args ...any) {
	if n.log != nil {
		n.log.Warn(msg, args...)
	}
}

// ensurePeers starts loops for roster peers and stops loops for removed ones.
func (n *Node) ensurePeers() {
	r, _ := n.rs.Current()
	want := map[string]bool{}
	for _, rn := range r.Nodes {
		if rn.ID != n.cfg.NodeID {
			want[rn.ID] = true
		}
	}
	// The received-mail evidence a new peer record starts from: the newest
	// acceptance its inbox rows record, read once per call and outside n.mu.
	n.mu.Lock()
	missing := false
	for id := range want {
		if _, ok := n.peers[id]; !ok {
			missing = true
		}
	}
	n.mu.Unlock()
	var rows []*store.InRecord
	if missing {
		rows = n.st.ListIn(ordinaryIn)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for id, p := range n.peers {
		if !want[id] {
			p.cancel()
			delete(n.peers, id)
		}
	}
	for id := range want {
		if _, ok := n.peers[id]; ok {
			continue
		}
		pctx, cancel := context.WithCancel(n.ctx)
		p := &peer{id: id, wake: make(chan struct{}, 1), cancel: cancel, lastRx: peerview.LastRx(rows, id)}
		n.peers[id] = p
		n.wg.Add(2)
		go func() { defer n.wg.Done(); n.peerLoop(pctx, p) }()
		go func() { defer n.wg.Done(); n.probeLoop(pctx, p) }()
	}
}

// peerDenied reports whether p is paused on an authentication/trust denial for
// the current roster. A new roster seq makes the denial stale so the next
// probe or sync can resume the peer.
func (n *Node) peerDenied(p *peer) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return p.denied && n.rs.Seq() == p.deniedSeq
}

func (n *Node) peer(id string) (*peer, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := n.peers[id]
	return p, ok
}

func (n *Node) wakePeer(id string) {
	if p, ok := n.peer(id); ok {
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
}

// rosterNode returns a roster entry from the current roster.
func (n *Node) rosterNode(id string) (*roster.Node, bool) {
	r, _ := n.rs.Current()
	if r == nil {
		return nil, false
	}
	return r.Lookup(id)
}

// rosterSignKey is keyLookup as the delegation ledger wants it: the roster's
// signing key for a node, parsed.
func (n *Node) rosterSignKey(id string) (ed25519.PublicKey, bool) {
	if id == n.cfg.NodeID {
		// This node signs its own grants-received and re-delegations; its own
		// key is not in keyLookup, which is about peers.
		return n.keys.Sign.Public().(ed25519.PublicKey), true
	}
	s, ok := n.keyLookup(id)
	if !ok {
		return nil, false
	}
	p, err := identity.ParseSignKey(s)
	if err != nil {
		return nil, false
	}
	return p, true
}

func (n *Node) keyLookup(id string) (string, bool) {
	rn, ok := n.rosterNode(id)
	if !ok || id == n.cfg.NodeID {
		return "", false
	}
	return rn.SignKey, true
}

func (n *Node) signKey(id string) (ed25519.PublicKey, error) {
	rn, ok := n.rosterNode(id)
	if !ok {
		return nil, fmt.Errorf("node %q not in roster", id)
	}
	return identity.ParseSignKey(rn.SignKey)
}

func ageS(t, now time.Time) int64 {
	if t.IsZero() {
		return -1
	}
	return int64(now.Sub(t) / time.Second)
}

// evidenceLocked returns the pair-mode evidence for p. Caller holds n.mu.
func (n *Node) evidenceLocked(p *peer, now time.Time) pairmode.Evidence {
	var peerListens bool
	if rn, ok := n.rosterNode(p.id); ok {
		peerListens = len(rn.Listen) > 0
		// Evidence is only about the endpoints advertised now.
		n.syncEndpointsLocked(p, rn.Listen)
	}
	ev := pairmode.Evidence{PeerListens: peerListens, LastDialOKAgeS: ageS(p.lastDialOK, now),
		LastDialFailAgeS: ageS(p.lastDialFail, now), LastRefusedAgeS: ageS(p.lastRefused, now),
		LastContactAgeS: ageS(p.lastContact, now), LastRxAgeS: peerview.AgeS(p.lastRx.At, now),
		LastRxPulled: p.lastRx.Pulled}
	if self, ok := n.rosterNode(n.cfg.NodeID); ok {
		ev.SelfListens = len(self.Listen) > 0
	}
	return ev
}

// updateModeLocked recomputes p's mode and logs transitions. Caller holds n.mu.
func (n *Node) updateModeLocked(p *peer, now time.Time) pairmode.Mode {
	m, why := pairmode.Decide(n.evidenceLocked(p, now))
	if m != p.mode {
		n.log.Info("pair mode change", "peer", p.id, "from", string(p.mode), "to", string(m), "reason", why)
		p.mode, p.modeSince = m, now
	}
	p.modeReason = why
	return m
}

// Mode returns the current pair mode for a peer id.
func (n *Node) Mode(id string) pairmode.Mode {
	p, ok := n.peer(id)
	if !ok {
		return pairmode.NoPathDeclared
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.updateModeLocked(p, time.Now())
}

func (n *Node) dialOK(p *peer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	p.lastDialOK, p.firstContactDone, p.lastErr, p.lastErrKind = now, true, "", ""
	n.updateModeLocked(p, now)
}

// dialFailed records that no advertised endpoint could be reached at all.
func (n *Node) dialFailed(p *peer, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	p.lastDialFail, p.firstContactDone, p.lastErr, p.lastErrKind = now, true, err.Error(), kindUnreachable
	n.updateModeLocked(p, now)
}

// dialRefused records that an endpoint answered but its service said no
// (503, 401, a bad signature). The host is reachable, so this is kept apart
// from dialFailed and does not overwrite a recent success.
func (n *Node) dialRefused(p *peer, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	p.lastRefused, p.firstContactDone, p.lastErr, p.lastErrKind = now, true, err.Error(), kindRefused
	n.updateModeLocked(p, now)
}

// touchContact records an authenticated inbound request from a peer.
func (n *Node) touchContact(id string) {
	p, ok := n.peer(id)
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	first := p.lastContact.IsZero()
	p.lastContact = now
	n.updateModeLocked(p, now)
	if first {
		n.log.Info("first contact from peer", "peer", id)
	}
}

// noteRx records that an envelope from the peer was accepted: committed for
// the first time, by either path. It is the one writer of lastRx and msgsRx;
// acceptInbound calls it once per fresh acceptance and never for a redelivery
// answered from dedupe or for a rejection. It does not touch lastContact: an
// envelope this node pulled is not the peer dialling this node.
func (n *Node) noteRx(id string, rx peerview.Reception) {
	p, ok := n.peer(id)
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	p.lastRx.Observe(rx)
	p.msgsRx++
	n.updateModeLocked(p, time.Now())
}

// syncFailed applies the per-peer backoff (SPEC 3); floor is a Retry-After.
func (n *Node) syncFailed(p *peer, err error, floor time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	d := n.boundedBackoff(exchange.Backoff(p.failures))
	if floor = n.boundedBackoff(floor); d < floor {
		d = floor
	}
	now := time.Now()
	p.failures++
	p.notBefore = now.Add(d)
	p.lastErr, p.lastErrKind = err.Error(), errorKind(err)
	// A failed dial is also pair-mode evidence. Without this, a peer whose every
	// sync gets connection-refused still looks like "no dial evidence yet" and
	// ICanDial trusts its roster declaration, so the pair can stick in DUPLEX
	// (flaky one-way T2: B reported DUPLEX while its dial was refused). Only a
	// real dial failure counts: an EOF/reset after the TLS request reached the
	// peer means the peer is reachable (T6 fault injection drops the response
	// after commit and expects the sender to retry, not to switch to THEY_DIAL).
	if p.lastErrKind == kindRefused {
		p.lastRefused = now
		n.updateModeLocked(p, now)
	} else {
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			p.lastDialFail = now
			n.updateModeLocked(p, now)
		}
	}
	var denied *deniedError
	if errors.As(err, &denied) {
		// Authentication or trust denial is not a transient network fault.
		// Stop dialing until a roster change or restart supplies new trust
		// material; waking from sleep must not turn this into a retry loop.
		p.denied = true
		p.deniedSeq = n.rs.Seq()
		p.deniedReason = err.Error()
		n.log.Warn("peer denied this node's requests; pausing retries until the roster changes", "peer", p.id,
			"reason", err.Error(), "roster_seq", p.deniedSeq)
	}
	// Per-retry detail at INFO; the one WARN per failure streak comes from
	// exchangeFailed (exchangelog.go).
	n.log.Info("sync failed", "peer", p.id, "err", err.Error(), "failures", p.failures, "retry_in", d.Round(time.Millisecond).String())
}

// backoffCap is this node's configured direct-retry ceiling (SPEC 3).
func (n *Node) backoffCap() time.Duration {
	if n.cfg != nil {
		return n.cfg.BackoffCap()
	}
	return time.Duration(exchange.BackoffCapSec) * time.Second
}

// boundedBackoff caps a node-level wait at its configured ceiling. A peer's
// Retry-After is honoured up to that ceiling; a hostile or broken value cannot
// park a peer indefinitely.
func (n *Node) boundedBackoff(d time.Duration) time.Duration {
	cap := n.backoffCap()
	if d > cap {
		return cap
	}
	if d < 0 {
		return 0
	}
	return d
}

func (n *Node) syncSucceeded(p *peer, peerSeq uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	p.failures, p.notBefore = 0, time.Time{}
	p.denied, p.deniedReason = false, ""
	p.lastSync, p.lastDialOK, p.firstContactDone, p.firstSyncDone, p.lastErr, p.lastErrKind = now, now, true, true, "", ""
	p.peerRosterSeq = peerSeq
	n.updateModeLocked(p, now)
}

// pendingCount counts envelopes waiting to leave for a peer.
func (n *Node) pendingCount(id string, includeInFlight bool) int {
	now := time.Now()
	return len(n.st.ListOut(func(o *store.OutRecord) bool {
		if o.Peer != id || !now.Before(o.Deadline) {
			return false
		}
		if o.State != envelope.Queued && o.State != envelope.WaitingPath &&
			!(includeInFlight && o.State == envelope.InFlight) {
			return false
		}
		return n.canSendStored(o)
	}))
}

// dueCount counts envelopes for a peer that may be offered now: waiting, not
// past their deadline, and past any retry time the receiver's retry answer set.
// Without the last test a message waiting out its backoff would wake the sync
// loop every second for nothing.
func (n *Node) dueCount(id string, now time.Time) int {
	return len(n.st.ListOut(func(o *store.OutRecord) bool {
		if o.Peer != id || !now.Before(o.Deadline) || now.Before(o.NextAttempt) {
			return false
		}
		if o.Protected != nil {
			return n.delegationPolicy != nil && o.State.Undelivered() && validProtectedRow(o)
		}
		if o.State != envelope.Queued && o.State != envelope.WaitingPath {
			return false
		}
		return n.canSendStored(o)
	}))
}

// syncDue decides whether the initiator side should dial p now (SPEC 4).
func (n *Node) syncDue(p *peer, now time.Time) bool {
	n.mu.Lock()
	seq := n.rs.Seq()
	if p.denied {
		if seq == p.deniedSeq {
			n.mu.Unlock()
			return false
		}
		// A new roster may carry the trust or address correction that made the
		// denial permanent; resume the peer from a clean backoff.
		p.denied, p.deniedReason = false, ""
		p.notBefore, p.failures = time.Time{}, 0
		for _, ep := range p.eps {
			if ep != nil {
				ep.notBefore = time.Time{}
			}
		}
	}
	mode := n.updateModeLocked(p, now)
	nb, last, acks := p.notBefore, p.lastSync, len(p.pendingAcks)
	n.mu.Unlock()
	if now.Before(nb) {
		return false
	}
	switch mode {
	case pairmode.Duplex:
		return acks > 0 || n.dueCount(p.id, now) > 0 || now.Sub(last) >= pairmode.SafetySyncSec*time.Second
	case pairmode.IDial:
		return acks > 0 || n.dueCount(p.id, now) > 0 || now.Sub(last) >= pairmode.SyncIntervalSec*time.Second
	case pairmode.NoPathMeasured:
		// The path is believed broken; retry pending work on backoff only.
		return n.dueCount(p.id, now) > 0
	}
	return false // THEY_DIAL holds; NO_PATH_DECLARED never dials
}

func (n *Node) peerLoop(ctx context.Context, p *peer) {
	if !sleepUntil(ctx, n.firstAt) {
		return
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		if n.syncDue(p, time.Now()) {
			_ = n.syncOnce(ctx, p)
		}
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		case <-t.C:
		}
	}
}

// probeLoop probes a listening peer every 60 s on a fixed schedule.
func (n *Node) probeLoop(ctx context.Context, p *peer) {
	if !sleepUntil(ctx, n.firstAt) {
		return
	}
	t := time.NewTicker(probe.IntervalSec * time.Second)
	defer t.Stop()
	for {
		if rn, ok := n.rosterNode(p.id); ok && len(rn.Listen) > 0 && !n.peerDenied(p) {
			n.probeOnce(ctx, p)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// probeWatch tallies the outcome of each peer's first probe after start-up. It
// exists for one diagnosis: a daemon whose outgoing dials all fail while the
// same binary run from a terminal connects at once is what a macOS process
// started by launchd without the Local Network permission looks like. One line
// at start-up saves the next operator an evening.
type probeWatch struct {
	mu     sync.Mutex
	first  map[string]bool
	judged bool
}

// note records one peer's first probe outcome and reports whether the first
// round is complete and every peer in it failed. listening is how many peers
// the roster gives this node a listener to probe. A nil map is tolerated so a
// zero probeWatch behaves (one probe, no verdict).
func (w *probeWatch) note(peer string, ok bool, listening int) (fire, decided bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.judged {
		return false, true
	}
	if w.first == nil {
		w.first = map[string]bool{}
	}
	if _, seen := w.first[peer]; !seen {
		w.first[peer] = ok
	}
	if listening <= 0 || len(w.first) < listening {
		return false, false
	}
	w.judged = true
	for _, ok := range w.first {
		if ok {
			return false, true
		}
	}
	return true, true
}

// firstProbeResult feeds one probe outcome to the tally. When every peer's
// first probe failed it logs exactly one line naming the macOS failure, because
// that is the one cause an operator cannot see from the daemon's other output:
// no route to host on every peer while the binary works from a terminal.
func (n *Node) firstProbeResult(peer string, ok bool) {
	if n.probes == nil {
		return
	}
	var listening int
	var ids []string
	if n.rs != nil {
		if r, _ := n.rs.Current(); r != nil {
			for _, rn := range r.Nodes {
				if rn.ID != n.cfg.NodeID && len(rn.Listen) > 0 {
					listening++
					ids = append(ids, rn.ID)
				}
			}
		}
	}
	fire, decided := n.probes.note(peer, ok, listening)
	if !decided || !fire {
		return
	}
	n.log.Warn("every peer failed its first probe after start-up: on macOS this is the signature of the local-network permission problem",
		"peers", strings.Join(ids, ","),
		"detail", "a process started by launchd cannot reach other machines on the local network until the \"Local Network\" "+
			"privacy permission is granted to it, and a command-line binary started by launchd never gets the prompt; the same "+
			"binary started from a terminal connects at once. The dial errors below are the operating system's, typically "+
			"\"dial tcp <peer>: connect: no route to host\". Install the system LaunchDaemon (a2a service install --system) "+
			"or grant the permission, then restart the service")
}

func sleepUntil(ctx context.Context, t time.Time) bool {
	d := time.Until(t)
	if d <= 0 {
		return ctx.Err() == nil
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// sweeper enforces deadlines and WAITING_PATH, once a second.
func (n *Node) sweeper(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	lastPurge := time.Now()
	// One worker and at most one pending wake. Neither network budget may
	// hold up this tick or a later deadline, even if a pass is still running.
	var hubDue chan struct{}
	var hubLast time.Time
	if n.relayOn() {
		hubDue = make(chan struct{}, 1)
		n.wg.Go(func() {
			for ctx.Err() == nil {
				select {
				case <-ctx.Done():
					return
				case <-hubDue:
					n.hubExchange(ctx)
				}
			}
		})
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		woke := n.noteSweeper(time.Now())
		now := wallClock(time.Now())
		if hubDue != nil && (woke || hubLast.IsZero() || now.Sub(hubLast) >= 30*time.Second) {
			select {
			case hubDue <- struct{}{}:
				hubLast = now
			default:
			}
		}
		n.expireProtected(now)
		for _, id := range n.st.OutIDs(func(o *store.OutRecord) bool { return ordinaryOut(o) && !o.State.Final() }) {
			o, ok := n.st.GetOut(id)
			if !ok || !ordinaryOut(o) || o.State.Final() {
				continue
			}
			expired := now.After(wallClock(o.Deadline))
			switch {
			case expired && o.State.Undelivered():
				if n.updateOutIf(id, "deadline", func(r *store.OutRecord) error {
					if !wallClock(time.Now()).After(wallClock(r.Deadline)) || !r.State.Undelivered() {
						return errOutMoved
					}
					r.SetState(envelope.FailedUndelivered, "deadline passed, never accepted")
					return nil
				}) {
					n.log.Error("message failed undelivered", "msg_id", id, "peer", o.Peer)
				}
			case expired && (o.State == envelope.Accepted || o.State == envelope.BlobWaiting) && !o.IsReceipt:
				if n.updateOutIf(id, "deadline", func(r *store.OutRecord) error {
					if !wallClock(time.Now()).After(wallClock(r.Deadline)) ||
						(r.State != envelope.Accepted && r.State != envelope.BlobWaiting) || r.IsReceipt {
						return errOutMoved
					}
					r.SetState(envelope.Unprocessed, "deadline passed with no processed receipt")
					return nil
				}) {
					n.log.Warn("message unprocessed at deadline", "msg_id", id, "peer", o.Peer)
				}
			case o.State == envelope.Queued || o.State == envelope.WaitingPath:
				m := n.Mode(o.Peer)
				waiting := m == pairmode.NoPathMeasured || (n.relayOn() && m == pairmode.NoPathDeclared)
				switch {
				case waiting && o.State != envelope.WaitingPath:
					why := n.waitingForPeer(o.Peer, o.Deadline)
					if n.markWaiting(id, why) {
						n.log.Warn("waiting for the peer to come online", "msg_id", id, "peer", o.Peer, "reason", why, "deadline", ids.Format(o.Deadline))
					}
				case o.State == envelope.WaitingPath && !waiting:
					if n.markQueued(id, "path is back: "+string(m)) {
						n.wakePeer(o.Peer)
					}
				case waiting && o.State == envelope.WaitingPath && o.Reason == "":
					n.markWaiting(id, n.waitingForPeer(o.Peer, o.Deadline))
				}
			}
		}
		for _, ref := range n.st.InRefs(func(r *store.InRecord) bool {
			return ordinaryIn(r) && (r.State == envelope.RxAccepted || r.State == envelope.RxAvailable || r.State == envelope.RxBlobWaiting) &&
				now.After(r.Deadline)
		}) {
			r, ok := n.st.GetIn(ref.From, ref.MsgID)
			if !ok {
				continue
			}
			// The list is a snapshot: an agent may have taken the message
			// since. Re-check inside the write, and record the receipt it owes
			// in the same write as the state change.
			err := n.commitReceipt(r.From, r.MsgID, envelope.StageExpired, "unprocessed", "deadline passed before any agent took it", nil,
				func(x *store.InRecord) error {
					switch x.State {
					case envelope.RxAccepted, envelope.RxAvailable, envelope.RxBlobWaiting:
					default:
						return errNotExpirable
					}
					if !time.Now().After(x.Deadline) {
						return errNotExpirable
					}
					x.SetState(envelope.RxExpired, "deadline passed before ack")
					return nil
				})
			if err != nil && !errors.Is(err, errNotExpirable) {
				n.log.Error("could not expire a message", "msg_id", r.MsgID, "peer", r.From, "err", err.Error())
			}
		}
		n.flushReceipts()
		if now.Sub(lastPurge) > time.Minute {
			n.st.Purge(now)
			if partials, tmps := n.cleanupStaleBlobs(wallClock(now), false); partials > 0 || tmps > 0 {
				n.log.Info("blob cleanup", "partials_removed", partials, "tmp_removed", tmps)
			}
			lastPurge = now
		}
	}
}

func (n *Node) setOut(id string, s envelope.SenderState, why string) {
	n.updateOutIf(id, "state "+string(s), func(o *store.OutRecord) error { o.SetState(s, why); return nil })
}

// errNotExpirable stops a state change that the row's current state or
// deadline no longer allows, without writing anything.
var errNotExpirable = errors.New("the row is not expirable")

// housekeeping checks the data directory and the roster drop folder.
func (n *Node) housekeeping(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := config.CheckLocal(n.dataDir, n.cfg); err != nil {
			n.fatal <- err
			return
		}
		n.pruneQuota()    // forget buckets idle enough to be full again
		n.flushReceipts() // finish promoting any receipt a crash left in a row
		n.scanIncoming()
		if n.enc != nil {
			// A retained key past its retention goes, and says so: from here on
			// a ciphertext sealed to it is undeliverable rather than late. A
			// removal that fails is reported and the key stays in the history;
			// Resolve refuses it on expiry regardless.
			removed, perr := n.enc.Prune(time.Now())
			if perr != nil {
				n.log.Warn("retained encryption key could not be fully dropped; it stays in the history until its files can be removed",
					"err", perr.Error())
			}
			for _, id := range removed {
				n.log.Info("retained encryption key dropped after its retention window", "key_id", id,
					"retention", store.DedupWindow.String())
			}
		}
	}
}

func (n *Node) startupRosterAndStatus() (*roster.Roster, *delegationstatus.Store, error) {
	cfg, logger, rs := n.cfg, n.log, n.rs
	n.scanIncoming()
	if partials, tmps := n.cleanupStaleBlobs(time.Now(), true); partials > 0 || tmps > 0 {
		logger.Info("blob cleanup at startup", "partials_removed", partials, "tmp_removed", tmps)
	}
	r, _ := rs.Current()
	if r == nil {
		return nil, nil, cfgErr(errors.New("no roster installed (a2a roster install <file>)"))
	}
	if _, ok := r.Lookup(cfg.NodeID); !ok {
		return nil, nil, cfgErr(fmt.Errorf("node %q is not in roster seq %d", cfg.NodeID, r.Seq))
	}
	// The loaded signing key, TLS pin, encryption key and bearer scopes must be
	// what the signed roster says about this node. A disagreement is a refused
	// start: running in a state no signed document describes is worse than not
	// starting.
	if problems := n.identityProblems(r); len(problems) > 0 {
		logger.Error("refusing to start: loaded identity does not match the current roster", "node", cfg.NodeID, "roster_seq", r.Seq)
		for _, p := range problems {
			logger.Error("identity mismatch", "problem", p)
		}
		return nil, nil, cfgErr(fmt.Errorf("this node's loaded identity does not match roster seq %d:\n  %s",
			r.Seq, strings.Join(problems, "\n  ")))
	}
	var status *delegationstatus.Store
	if n.delegationNormalOrUnprovisioned() {
		var err error
		status, err = n.loadDelegationStatus()
		if err != nil {
			return nil, nil, cfgErr(fmt.Errorf("delegation status: %w", err))
		}
	}
	return r, status, nil
}

// scanIncoming installs carried roster files from roster/incoming/.
func (n *Node) scanIncoming() {
	dir := n.rs.IncomingDir()
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		p := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		n.installRoster(raw, nil, "incoming/"+e.Name())
		os.Remove(p)
	}
}

func (n *Node) installRoster(raw []byte, fetch func(uint64) ([]byte, error), source string) {
	n.delegationAuthMu.Lock()
	ok, err := n.rs.Install(raw, fetch)
	n.delegationAuthMu.Unlock()
	switch {
	case ok && errors.Is(err, roster.ErrNotDurable):
		// In effect, and what a restart will load, so act on it as on a
		// clean install; the warning says a crash may bring back the old one.
		n.log.Warn("roster installed, but its durability could not be confirmed", "source", source,
			"seq", n.rs.Seq(), "err", err.Error())
		if cur, _ := n.rs.Current(); cur != nil {
			n.applyRosterBudget(cur)
			n.noteRotation(cur)
		}
		n.refreshStartRecord()
		if n.ctx != nil {
			n.ensurePeers()
		}
		n.publishProfileViolationCheck()
	case errors.Is(err, roster.ErrFork):
		// Both branch tips are logged as their own fields as well as inside
		// the sentence: an operator reconciling two branches greps for the
		// hashes, and a log line that holds them only in prose is one
		// nobody can feed to anything.
		if f := n.rs.Fork(); f != nil {
			n.log.Error("ROSTER_FORK", "source", source, "tips", strings.Join(f.Hashes, ","),
				"fork_seq", f.Seq, "epoch", f.Epoch, "err", err.Error())
		} else {
			n.log.Error("ROSTER_FORK", "source", source, "err", err.Error())
		}
	case errors.Is(err, roster.ErrBaseMoved):
		// Other installs kept winning the race; the next probe offers it again.
		n.log.Warn("roster install deferred", "source", source, "err", err.Error())
	case err != nil:
		n.log.Warn("roster refused", "source", source, "err", err.Error())
	case ok:
		r, _ := n.rs.Current()
		n.applyRosterBudget(r)
		n.noteRotation(r)
		n.refreshStartRecord()
		n.log.Info("roster installed", "source", source, "seq", n.rs.Seq(), "roster_v", r.RosterV, "epoch", r.Epoch,
			"recovery", r.Recovery, "signers", strings.Join(r.Signers, ","))
		if r.RosterV < roster.RosterV2 {
			n.log.Warn("roster v1 accepted: single-signature rosters are deprecated; this node accepts one only while its own roster is v1",
				"seq", r.Seq, "signed_by", strings.Join(r.Signers, ","))
		}
		if n.ctx != nil {
			n.ensurePeers()
		}
		n.publishProfileViolationCheck()
	}
}

// ReadyName is the readiness signal: written only after every listener this
// node requires is bound, and removed when serving stops. It carries the same
// identity as the run record - pid and process start time - so a reader checks
// the process rather than trusting a file (batch twenty-nine, item 6).
const ReadyName = "ready.json"

// ReadyPath is where a reader looks for the readiness signal.
func ReadyPath(dataDir string) string { return filepath.Join(dataDir, "run", ReadyName) }

// readyRecord is what run/ready.json holds. The delegation fields mirror the
// section 9.2 readiness report used by `a2a protected check --live` and
// `a2a protected summary` (see delegationcheck.LiveReport), so the file and the
// checks agree. With defaults (no manifest, switches off) mode is
// "unprovisioned", ready is true and no protected artifact is created.
type readyRecord struct {
	Version            int                         `json:"v"`
	PID                int                         `json:"pid"`
	Started            string                      `json:"started"`
	DataDir            string                      `json:"data_dir"`
	APIAddr            string                      `json:"api_addr"`
	Listen             string                      `json:"listen,omitempty"`
	At                 string                      `json:"at"`
	Mode               string                      `json:"mode"`
	Roles              []string                    `json:"roles"`
	Profile            string                      `json:"profile,omitempty"`
	State              string                      `json:"state"`
	Ready              bool                        `json:"ready"`
	Reason             string                      `json:"reason,omitempty"`
	Predicates         []delegationcheck.Predicate `json:"predicates"`
	Readiness          *delegationcheck.LiveReport `json:"readiness"`
	ClockUncertaintyMS int                         `json:"clock_uncertainty_ms,omitempty"`
	PolicyIssuedAt     string                      `json:"policy_issued_at,omitempty"`
	PolicyNotAfter     string                      `json:"policy_not_after,omitempty"`
}

// startRecordFile is state/start.json: the build and process that last served
// this data directory, and the roster it loaded. `binary_version` reads the
// first two; `deployment_roster` reads the last (batch thirty-four).
type startRecordFile struct {
	Version    string `json:"version"`
	At         string `json:"at"`
	PID        int    `json:"pid"`
	RosterSeq  uint64 `json:"roster_seq"`
	RosterHash string `json:"roster_hash,omitempty"`
}

// publishStart records that this process is the live one for the directory:
// the version record doctor compares against, the run record and its mirrors,
// the readiness signal, and the restart marker launchd watches. It is called
// once, after both listeners are bound and before either serves, so a start
// that dies on a bind leaves the previous start's evidence untouched and no
// reader is told a half-bound process is ready (batch twenty-nine, items 5 and
// 6). A file that cannot be written is one warning each; the node serves.
func (n *Node) publishStart(api net.Addr, listen string, seq uint64) {
	startRec := startRecordFile{Version: n.version, At: ids.Now(), PID: os.Getpid(), RosterSeq: seq}
	// The roster this process loaded: `deployment_roster` compares it with the
	// file on disk, so a node serving a document nobody installed any more is
	// a failed check rather than an invisible state (batch thirty-four).
	if cur, raw := n.rs.Current(); cur != nil && len(raw) > 0 {
		if h, err := roster.Hash(raw); err == nil {
			startRec.RosterHash = h
		}
	}
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dataDir, "state", "start.json"), startRec, 0o600); err != nil {
		n.warn("the start record could not be written; a2a doctor will report the binary version as unknown", "err", err.Error())
	}
	if err := n.writeRunFiles(api); err != nil {
		n.warn("the run record could not be written; the daemon is serving, but a command without --data-dir cannot find it from the record",
			"path", service.RunRecordPath(n.dataDir), "err", err.Error())
	}
	dir := n.dataDir
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	live, lerr := delegationcheck.LiveWithOptions(n.dataDir, delegationcheck.LiveOptions{
		DiskOnly: true,
		Clock: func(u time.Duration) error {
			if err := delegationclock.CheckOSClockReader(); err != nil {
				return err
			}
			if !readClockSynchronization(u) {
				return delegationclock.ErrUnsynchronized
			}
			return nil
		},
	})
	if lerr != nil || live == nil {
		reason := ""
		if lerr != nil {
			reason = lerr.Error()
		}
		mode := string(n.delegationMode)
		if mode == "" {
			mode = string(delegationprovisioning.ModeUnprovisioned)
		}
		live = &delegationcheck.LiveReport{
			Version: delegationcheck.ReportVersion, Mode: mode,
			Roles: []string{}, Ready: false, State: "not_ready", Reason: reason,
			Predicates: []delegationcheck.Predicate{},
		}
	}
	rec := readyRecord{Version: delegationcheck.ReportVersion,
		PID: os.Getpid(), Started: n.selfStarted, DataDir: dir,
		APIAddr: api.String(), Listen: listen, At: time.Now().UTC().Format(time.RFC3339),
		Mode: live.Mode, Roles: live.Roles, Profile: n.delegationProfile,
		State: live.State, Ready: live.Ready, Reason: live.Reason,
		Predicates: live.Predicates, Readiness: live,
		ClockUncertaintyMS: int(n.effectiveDelegationClockUncertainty() / time.Millisecond)}
	if n.delegationPolicy != nil {
		// Capture the loaded policy's validity window so live readiness can
		// re-evaluate policy_current as time passes without reading a newer
		// policy or configuration from disk before restart (section 9.5).
		rec.PolicyIssuedAt = n.delegationPolicy.IssuedAt
		rec.PolicyNotAfter = n.delegationPolicy.NotAfter
	}
	if _, err := fsutil.WriteJSONAtomic(ReadyPath(n.dataDir), rec, 0o644); err != nil {
		n.warn("the readiness signal could not be written; a supervisor or a test that waits for it will not see this start",
			"path", ReadyPath(n.dataDir), "err", err.Error())
	}
	if err := service.TouchRunMarker(n.dataDir); err != nil {
		n.warn("the restart marker could not be written; launchd will not restart this unit after a crash",
			"path", service.RunMarkerPath(n.dataDir), "err", err.Error())
	}
	service.ClearConfigRefusal(n.dataDir)
}

// refreshStartRecord keeps state/start.json naming the roster this process is
// serving. A roster installed while the daemon runs (the housekeeping scan, or
// a peer's segment) changes what the node answers with; a record left at the
// start's roster would make doctor's deployment_roster fail on a healthy
// node, which is a check people learn to scroll past. The record's other
// fields are the process's, so they are kept as they are.
func (n *Node) refreshStartRecord() {
	cur, raw := n.rs.Current()
	if cur == nil || len(raw) == 0 {
		return
	}
	h, err := roster.Hash(raw)
	if err != nil {
		return
	}
	path := filepath.Join(n.dataDir, "state", "start.json")
	var rec startRecordFile
	if err := fsutil.ReadJSON(path, &rec); err != nil {
		// No start record (a node started before this field existed, or one
		// that has not published yet): there is nothing to keep in step.
		return
	}
	if rec.RosterHash == h && rec.RosterSeq == cur.Seq {
		return
	}
	rec.RosterHash, rec.RosterSeq = h, cur.Seq
	if _, err := fsutil.WriteJSONAtomic(path, rec, 0o600); err != nil {
		n.warn("the start record could not be updated with the roster this process now serves; doctor reports deployment_roster from the start of this process",
			"path", path, "err", err.Error())
	}
}

// writeRunFiles publishes what a command that was given no --data-dir needs to
// find this node (batch twenty-four, item A): the local API address, and the
// record of which process is serving this directory and since when (batch
// twenty-five, written from batch twenty-eight on). A record is evidence only
// while the run is alive, so it carries the pid and the process start time; a
// reader checks the process, the start time and the address before believing
// any of it. The files are written atomically and replaced on every start, so a
// restart cannot leave an older record behind. run/data_dir stays as a plain
// mirror for scripts written against the earlier release; it carries no
// identity and is not evidence. A record that cannot be written leaves one note
// under state/ for doctor to report, and does not stop anything.
// The bearer tokens are not written here: they belong to internal/agenttok,
// which also reads them before the identity check runs.
func (n *Node) writeRunFiles(addr net.Addr) error {
	// The record names the directory as an absolute path: a daemon started
	// with a relative --data-dir is in the same directory, and a record that
	// says "a" means nothing to a command run from somewhere else.
	dir := n.dataDir
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	rec := service.RunRecord{
		PID:     os.Getpid(),
		DataDir: dir,
		APIAddr: addr.String(),
		Written: time.Now().UTC().Format(time.RFC3339),
	}
	if start, err := service.ProcessStart(os.Getpid()); err == nil {
		rec.Started = start.UTC().Format(time.RFC3339)
	} else {
		// The record is still written, and says so by naming no start time:
		// resolution will then fall back rather than claim a running instance
		// it cannot check.
		n.warn("this process's start time cannot be read, so the run record cannot prove the daemon is alive; a command without --data-dir will fall back to the installed registration",
			"err", err.Error())
	}
	if exe, err := os.Executable(); err == nil {
		rec.Binary = exe
	}
	// The record is the one run file whose absence a reader cannot tell from
	// "no daemon ran": a failure to write it is remembered where doctor can
	// read it, and cleared by the next write that succeeds (batch
	// twenty-eight). The node serves either way; the caller says so once.
	var firstErr error
	if err := service.WriteRunRecord(n.dataDir, rec); err != nil {
		firstErr = fmt.Errorf("write %s: %w", service.RunRecordPath(n.dataDir), err)
		if merr := service.WriteRunRecordError(n.dataDir, service.RunRecordError{
			At:    rec.Written,
			PID:   rec.PID,
			Path:  service.RunRecordPath(n.dataDir),
			Error: err.Error(),
		}); merr != nil {
			n.warn("the failure to write the run record could not be recorded either; doctor will show the record as absent",
				"path", service.RunRecordErrorPath(n.dataDir), "err", merr.Error())
		}
	} else if err := service.ClearRunRecordError(n.dataDir); err != nil {
		n.warn("the note that a run record could not be written could not be removed", "path", service.RunRecordErrorPath(n.dataDir), "err", err.Error())
	}
	// The mirrors are for scripts written against the earlier release. They are
	// attempted even when the record failed: the address is how an operator
	// reaches a daemon whose record is missing.
	if _, err := fsutil.WriteFileAtomic(filepath.Join(n.dataDir, "run", "api.addr"), []byte(addr.String()+"\n"), 0o644); err != nil && firstErr == nil {
		firstErr = fmt.Errorf("write %s: %w", filepath.Join(n.dataDir, "run", "api.addr"), err)
	}
	if _, err := fsutil.WriteFileAtomic(filepath.Join(n.dataDir, "run", "data_dir"), []byte(n.dataDir+"\n"), 0o644); err != nil && firstErr == nil {
		firstErr = fmt.Errorf("write %s: %w", filepath.Join(n.dataDir, "run", "data_dir"), err)
	}
	return firstErr
}

// limiter returns the per-sender budget, creating the default one on first use
// so a Node built directly (tests, tools) behaves like a served daemon.
// encryptionKey resolves the key id a payload names against the retained key
// history. A Node built without a history (tests, tools) resolves only its
// current key, which is the pre-rotation shape.
func (n *Node) encryptionKey(keyID string) (key *ecdh.PrivateKey, retained, ok bool) {
	if n.enc != nil {
		return n.enc.Resolve(keyID)
	}
	if n.keys == nil || n.keys.Enc == nil {
		return nil, false, false
	}
	if identity.Fingerprint(n.keys.Enc.PublicKey().Bytes()) == keyID {
		return n.keys.Enc, false, true
	}
	return nil, false, false
}

// pruneQuota drops idle per-sender token buckets so a long-lived daemon does
// not retain state for senders that are no longer active.
func (n *Node) pruneQuota() int { return n.limiter().Prune() }

func (n *Node) limiter() *quota.Limiter {
	n.quotaOnce.Do(func() {
		if n.quota == nil {
			n.quota = quota.New(quota.Default())
		}
	})
	return n.quota
}

// applyRosterBudget installs the per-sender budget the signed roster carries.
// A roster without a limits block means the built-in default. The verifier has
// already refused an unusable block, and one that arrived before the rule
// existed falls back to the default (checkLimits is what a new install has to
// pass), which is logged rather than applied silently.
func (n *Node) applyRosterBudget(r *roster.Roster) {
	l := n.limiter()
	if r.Limits != nil && !r.Limits.Budget().Valid() {
		n.log.Warn("the current roster carries an unusable limits block; keeping the budget in force",
			"roster_seq", r.Seq, "sender_rps", r.Limits.SenderRPS, "sender_burst", r.Limits.SenderBurst)
		return
	}
	b := r.Limits.Budget()
	if l.Limits() == b {
		return
	}
	l.SetLimits(b)
	if n.ctx != nil {
		n.log.Info("per-sender request budget changed by the roster", "sender_rps", b.Rate, "sender_burst", b.Burst, "roster_seq", r.Seq)
	}
}

func trimNL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

// scopeNames is the start-up log's view of the bearers this node loaded: the
// canonical principal of each, so human:mark and agent:node/name are not
// flattened into an agent name a reader could mistake for a person.
func scopeNames(scopes []agenttok.Scope) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		out = append(out, s.Principal())
	}
	return out
}

// delegationNormalOrUnprovisioned reports whether the normal-mode delegation
// endpoints and loaders are active. Legacy nodes built without a manifest
// keep the historical loader behavior.
func (n *Node) delegationNormalOrUnprovisioned() bool {
	if n == nil {
		return false
	}
	switch n.delegationMode {
	case "", delegationprovisioning.ModeUnprovisioned, delegationprovisioning.ModeNormal:
		return true
	}
	return false
}

// delegationNormalOnly reports whether protected delegation services run.
func (n *Node) delegationNormalOnly() bool {
	return n == nil || n.delegationMode == "" || n.delegationMode == delegationprovisioning.ModeUnprovisioned || n.delegationMode == delegationprovisioning.ModeNormal
}
