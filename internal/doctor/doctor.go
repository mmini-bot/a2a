// Package doctor answers one operator question - "is this node healthy and
// correctly configured?" - by reading what the node holds and nothing else. It
// never writes: every file is opened read-only, no directory is created, and
// the only network traffic is a TLS handshake to an endpoint the signed roster
// already advertises.
//
// A check that cannot be made prints unknown, never pass: a doctor that
// reassures you falsely is worse than no doctor. Only fail closes the
// deployment gate (a non-zero exit); warn and unknown are for the operator's
// eyes.
package doctor

import (
	"crypto/ecdh"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"crypto/ed25519"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/enckeys"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/secretfile"
	"github.com/mmini-bot/a2a/internal/startcheck"
	"github.com/mmini-bot/a2a/internal/store"
)

// Statuses, in the words the one-line output uses.
const (
	Pass    = "pass"
	Warn    = "warn"
	Fail    = "fail"
	Unknown = "unknown"
)

// Check is one question and its answer.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Report is every check, in a fixed order.
type Report struct {
	Node   string  `json:"node,omitempty"`
	Checks []Check `json:"checks"`
	Fail   int     `json:"fail"`
}

func (r *Report) add(name, status, format string, a ...any) {
	r.Checks = append(r.Checks, Check{Name: name, Status: status, Detail: fmt.Sprintf(format, a...)})
	if status == Fail {
		r.Fail++
	}
}

// StartRecord is what the daemon writes on a successful start (state/start.json).
// RosterHash is the identity of the roster the process loaded - refreshed when
// a roster is installed while it runs - so `deployment_roster` can compare
// what the node is serving with what a restart would load (batch thirty-four).
type StartRecord struct {
	Version    string `json:"version"`
	At         string `json:"at"`
	PID        int    `json:"pid"`
	RosterSeq  uint64 `json:"roster_seq"`
	RosterHash string `json:"roster_hash,omitempty"`
}

// Run performs every check against dataDir. version is the running binary's
// version, as `a2a version` would print it.
func Run(dataDir, version string) *Report { return run(dataDir, version, false) }

// RunInDaemon is Run for the daemon process answering a doctor request. Only
// that process knows whether the daemon runs as a Windows service.
func RunInDaemon(dataDir, version string) *Report { return run(dataDir, version, true) }

func run(dataDir, version string, inDaemon bool) *Report {
	rep := &Report{Checks: []Check{}}
	cfg, err := config.Load(dataDir)
	if err != nil {
		rep.add("config", Fail, "%v", err)
	} else if err := config.CheckLocal(dataDir, cfg); err != nil {
		rep.add("config", Fail, "%v", err)
	} else {
		rep.Node = cfg.NodeID
		rep.add("config", Pass, "node %s, data directory is the one it was initialised on", cfg.NodeID)
	}
	var kr roster.Keyring
	if cfg != nil {
		if k, err := cfg.Keyring(); err != nil {
			rep.add("pinned_keys", Fail, "a pinned key does not parse: %v", err)
		} else {
			kr = k
		}
	}

	rs := checkPinnedKeys(rep, cfg, kr, dataDir)
	checkNodeIdentity(rep, cfg, dataDir, rs)
	checkBearerScope(rep, cfg, dataDir, rs)
	checkSecretFiles(rep, dataDir)
	checkAgentKeys(rep, cfg, dataDir, rs)
	checkPublicGateway(rep, cfg, dataDir, rs)
	checkRosterChain(rep, rs)
	checkEndpoints(rep, dataDir, rs)
	if cfg != nil && cfg.Listen != "" {
		checkListener(rep, cfg.Listen, inDaemon)
	}
	checkDurability(rep)
	checkStoreIndex(rep, dataDir)
	checkInboxBacklog(rep, dataDir, cfg)
	checkDisk(rep, dataDir)
	checkVersion(rep, dataDir, version)
	checkRunRecord(rep, dataDir)
	checkDeploymentRoster(rep, dataDir, rs)
	checkSelftest(rep, dataDir, version, rosterIdentity(rs))
	return rep
}

// rosterIdentity is the hash of the node's current roster: the identity a
// ceremony record binds to. Empty when the node holds no current roster, which
// is a gap the rest of the report already names.
func rosterIdentity(rs *roster.Store) string {
	if rs == nil {
		return ""
	}
	cur, raw := rs.Current()
	if cur == nil || len(raw) == 0 {
		return ""
	}
	h, err := roster.Hash(raw)
	if err != nil {
		return ""
	}
	return h
}

func checkPinnedKeys(rep *Report, cfg *config.Config, kr roster.Keyring, dataDir string) *roster.Store {
	const name = "pinned_keys"
	if cfg == nil || kr.Captain == nil {
		rep.add(name, Fail, "no captain key is pinned, so no roster can be verified")
		return nil
	}
	rs, err := roster.OpenStoreReadOnly(dataDir, kr)
	if err != nil {
		rep.add(name, Fail, "the current roster does not verify against the pinned keys: %v", err)
		return nil
	}
	cur, _ := rs.Current()
	if cur == nil {
		rep.add(name, Fail, "no roster is installed")
		return nil
	}
	pinned := []string{"captain"}
	if kr.Mate != nil {
		pinned = append(pinned, "mate")
	}
	if kr.Recovery != nil {
		pinned = append(pinned, "recovery")
	}
	detail := fmt.Sprintf("pinned %s; roster seq %d signed by %s", strings.Join(pinned, "+"),
		cur.Seq, strings.Join(cur.Signers, "+"))
	if cur.RosterV >= roster.RosterV2 && len(pinned) < 2 {
		rep.add(name, Fail, "%s: a v2 roster needs two pinned keys, and only one is pinned", detail)
		return rs
	}
	rep.add(name, Pass, "%s; every signer is a pinned key", detail)
	return rs
}

// checkNodeIdentity compares what this node loaded with what the signed roster
// says about it: the keys a node answers for are the ones an operator believes
// it answers for, or every peer refuses its requests and no signed document
// describes what it is doing.
func checkNodeIdentity(rep *Report, cfg *config.Config, dataDir string, rs *roster.Store) {
	const name = "node_identity"
	if cfg == nil || rs == nil {
		rep.add(name, Unknown, "no roster to compare this node's keys with")
		return
	}
	cur, _ := rs.Current()
	if cur == nil {
		rep.add(name, Unknown, "no roster is installed")
		return
	}
	node, ok := cur.Lookup(cfg.NodeID)
	if !ok {
		rep.add(name, Fail, "node %q is not in roster seq %d", cfg.NodeID, cur.Seq)
		return
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		rep.add(name, Fail, "this node's keys cannot be loaded: %v", err)
		return
	}
	// The pass sentence names only what was compared: a roster that pins no
	// encryption key for this node leaves that unobserved, and saying it
	// matched would be a claim the check did not make (batch twenty-two,
	// item 3).
	compared := []string{"the signing key", "the TLS pin"}
	sign := identity.SignKeyString(keys.Sign.Public().(ed25519.PublicKey))
	if sign != node.SignKey {
		rep.add(name, Fail, "the loaded signing key is %s but the roster gives this node %s", sign, node.SignKey)
		return
	}
	if keys.SPKI != node.TLSSPKI {
		rep.add(name, Fail, "the loaded TLS certificate has SPKI %s but the roster pins %s", keys.SPKI, node.TLSSPKI)
		return
	}
	var unobserved string
	if node.EncKey != "" {
		compared = append(compared, "the encryption key")
		want, err := identity.ParseEncKey(node.EncKey)
		if err != nil {
			rep.add(name, Fail, "the roster's encryption key for this node does not parse: %v", err)
			return
		}
		wantID := identity.Fingerprint(want.Bytes())
		st, err := doctorKeyState(dataDir, keys.Enc, wantID)
		if err != nil {
			rep.add(name, Fail, "the retained keys cannot be read: %v", err)
			return
		}
		// The daemon's decision, not a second opinion (batch eleven, item 6):
		// where it refuses, doctor fails; where it warns a rotation is in
		// progress, doctor warns in the same words.
		switch d := startcheck.DecideRotation(cur.Seq, wantID, st, time.Now()); {
		case d.Fatal != "":
			rep.add(name, Fail, "%s", d.Fatal)
			return
		case d.Pending:
			rep.add(name, Warn, "%s", d.Warning)
			return
		}
	} else {
		unobserved = "; the roster pins no encryption key for this node, so none was compared"
	}
	rep.add(name, Pass, "%s match roster seq %d%s", strings.Join(compared, ", "), cur.Seq, unobserved)
}

// doctorKeyState is what this node holds of the encryption key the roster
// names, in the shape the shared decision takes. A retained record whose key
// file will not open counts as not held: the daemon cannot resolve it either,
// and a key that cannot open what was sealed to it may as well not be there.
func doctorKeyState(dataDir string, current *ecdh.PrivateKey, wantID string) (startcheck.KeyState, error) {
	held, err := enckeys.Inspect(dataDir, current)
	if err != nil {
		return startcheck.KeyState{}, err
	}
	st := startcheck.KeyState{CurrentKeyID: enckeys.KeyID(current.PublicKey())}
	for _, k := range held {
		if k.KeyID != wantID {
			continue
		}
		if k.State == enckeys.KeyCurrent {
			st.Held = true
			return st, nil
		}
		if k.Usable && !k.RetiredAt.IsZero() {
			st.Held, st.Retained, st.RetiredAt, st.RetiredKnown = true, true, k.RetiredAt, true
			return st, nil
		}
		return st, nil // retained but unreadable: not held, as the daemon sees it
	}
	return st, nil
}

// checkBearerScope asks the question the daemon asks at start-up: is every
// local bearer token scoped to an agent the signed roster gives this node? A
// token outside the roster is a refused start, so it is a failed check here
// (batch eleven, item 6). The other direction - a roster agent with no token -
// is a warning, exactly as it is for the daemon.
func checkBearerScope(rep *Report, cfg *config.Config, dataDir string, rs *roster.Store) {
	const name = "bearer_scope"
	if cfg == nil || rs == nil {
		rep.add(name, Unknown, "no verified roster to compare this node's bearer scopes with")
		return
	}
	cur, _ := rs.Current()
	if cur == nil {
		rep.add(name, Unknown, "no roster is installed")
		return
	}
	node, ok := cur.Lookup(cfg.NodeID)
	if !ok {
		rep.add(name, Fail, "node %q is not in roster seq %d", cfg.NodeID, cur.Seq)
		return
	}
	local, err := agenttok.ListScopes(dataDir)
	if err != nil {
		rep.add(name, Fail, "the local bearer tokens cannot be listed: %v", err)
		return
	}
	humans := make([]string, 0, len(cur.Humans))
	for _, h := range cur.Humans {
		humans = append(humans, h.ID)
	}
	if probs := startcheck.OutOfScope(cur.Seq, cfg.NodeID, humans, node.Agents, local); len(probs) > 0 {
		rep.add(name, Fail, "%s", strings.Join(probs, "; "))
		return
	}
	if missing := startcheck.UnspokenFor(cfg.NodeID, node.Agents, local); len(missing) > 0 {
		rep.add(name, Warn, "%s", startcheck.UnspokenForSentence(missing))
		return
	}
	rep.add(name, Pass, "every local bearer token names a principal roster seq %d grants (operator, or a human, or an agent of node %s)",
		cur.Seq, cfg.NodeID)
}

// secretFiles are the files on this node whose contents are credentials or
// private keys: the operator's bearer, every agent's bearer, the host's signing
// and encryption keys, the TLS key, and the retained encryption keys. Another
// local user's write access to any one of them is a rewritten bearer or a
// stolen identity, so doctor asks each of them the same question the node's
// start-up asks.
func secretFiles(dataDir string) []string {
	files := []string{filepath.Join(dataDir, "run", "api.token")}
	for _, pat := range []string{
		filepath.Join(dataDir, "run", "agents", "*.token"),
		filepath.Join(dataDir, "run", "humans", "*.token"),
		filepath.Join(dataDir, "keys", "*.ed25519"),
		filepath.Join(dataDir, "keys", "*.x25519"),
		filepath.Join(dataDir, "keys", "tls.pem"),
		filepath.Join(dataDir, enckeys.Dir, "*.x25519"),
	} {
		matches, err := filepath.Glob(pat)
		if err != nil {
			continue
		}
		files = append(files, matches...)
	}
	return files
}

// checkSecretFiles reports the platform's own evidence that each secret file is
// protected - the mode on Unix, the trustee list of the access control list on
// Windows - and fails when one of them is writable by another user, or its
// protection cannot be read at all (batch thirty-three). A file that does not
// exist is skipped: an uninitialised node has none, and the checks that own
// that gap already say so.
func checkSecretFiles(rep *Report, dataDir string) {
	const name = "secret_files"
	var protected, problems []string
	for _, p := range secretFiles(dataDir) {
		rel, rerr := filepath.Rel(dataDir, p)
		if rerr != nil {
			rel = p
		}
		kind := secretfile.Key
		if strings.HasSuffix(p, ".token") {
			kind = secretfile.Token
		}
		evidence, err := secretfile.Check(p, kind)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			// A platform that could not answer names no file in its own
			// sentence, so the row names it here.
			var un *secretfile.Unavailable
			if errors.As(err, &un) {
				problems = append(problems, fmt.Sprintf("%s: %v", rel, err))
			} else {
				problems = append(problems, err.Error())
			}
			continue
		}
		protected = append(protected, fmt.Sprintf("%s %s", rel, evidence))
	}
	switch {
	case len(problems) > 0:
		rep.add(name, Fail, "%s", strings.Join(problems, "; "))
	case len(protected) == 0:
		rep.add(name, Unknown, "no bearer token or private key is present yet, so there is nothing whose protection could be read")
	default:
		rep.add(name, Pass, "%d secret file(s) protected: %s", len(protected), strings.Join(protected, "; "))
	}
}

func checkRosterChain(rep *Report, rs *roster.Store) {
	const name = "roster_chain"
	if rs == nil {
		rep.add(name, Unknown, "no verified roster to walk")
		return
	}
	cur, _ := rs.Current()
	versions, problems, err := rs.VerifiedHistory()
	if err != nil {
		rep.add(name, Fail, "the roster history could not be read: %v", err)
		return
	}
	var unexplained []string
	for _, p := range problems {
		if !p.Explained {
			unexplained = append(unexplained, p.Reason)
		}
	}
	if len(unexplained) > 0 {
		rep.add(name, Fail, "the roster history is broken: %s", strings.Join(unexplained, "; "))
		return
	}
	// Re-derive the epoch rule over the authenticated chain, oldest first.
	for i := len(versions) - 1; i > 0; i-- {
		base, err := roster.Parse(versions[i].Raw)
		if err != nil {
			rep.add(name, Fail, "history seq %d does not parse: %v", versions[i].Seq, err)
			return
		}
		cand, err := roster.Parse(versions[i-1].Raw)
		if err != nil {
			rep.add(name, Fail, "history seq %d does not parse: %v", versions[i-1].Seq, err)
			return
		}
		if err := roster.TransitionProblem(base, cand); err != nil {
			rep.add(name, Fail, "seq %d does not follow seq %d: %v", cand.Seq, base.Seq, err)
			return
		}
	}
	// The sentence names the scope the check actually walked: with a
	// re-baseline on record the versions below it were never verified, so
	// "prev chain intact" may only be said about the versions above it
	// (batch twenty-two, item 3).
	scope := fmt.Sprintf("%d authenticated version(s)", len(versions))
	if len(problems) > 0 {
		scope = fmt.Sprintf("%d authenticated version(s) above the recorded baseline (the chain below it is not verified)", len(versions))
	}
	env := fmt.Sprintf("roster_v %d", cur.RosterV)
	status, detail := Pass, fmt.Sprintf("seq %d, epoch %d, %s, %s, prev chain intact among them",
		cur.Seq, cur.Epoch, env, scope)
	if cur.RosterV < roster.RosterV2 {
		status = Warn
		detail = fmt.Sprintf("seq %d, epoch %d, v1 envelope (no roster_v), %s, prev chain intact among them; "+
			"a v1 roster is deprecated and refused once this node holds a v2 one", cur.Seq, cur.Epoch, scope)
	}
	if len(problems) > 0 {
		detail += fmt.Sprintf("; %s", problems[0].Reason)
	}
	rep.add(name, status, "%s", detail)
}

// checkEndpoints dials every advertised endpoint and verifies the TLS pin the
// roster carries for that node. Its severity follows one question: has this
// node ever reached that peer from here?
//
//   - FAIL when it has (a successful dial recorded, or a per-endpoint success):
//     a peer that answered before and does not now is a regression, and
//     someone must look (batch thirty-two);
//   - WARN when it never has: on a node behind a NAT the peers may be reachable
//     only in the other direction, which is the designed path (THEY_DIAL /
//     I_DIAL) - and a check nobody can pass is a check nobody reads. The row
//     still lists every unreachable endpoint, so nothing is hidden;
//   - PASS when every advertised endpoint answers.
//
// Identity is decided on its own evidence, every run (batch twenty-two, item
// 1). An endpoint that answers with a certificate this roster does not pin is
// a failure whatever the reachability history is: the daemon's record of an
// earlier failure - of any kind - is not evidence about the identity presented
// now.
func checkEndpoints(rep *Report, dataDir string, rs *roster.Store) {
	const name = "endpoints"
	if rs == nil {
		rep.add(name, Unknown, "no verified roster to read endpoints from")
		return
	}
	cur, _ := rs.Current()
	if err := roster.CheckEndpoints(cur); err != nil {
		rep.add(name, Fail, "%v", err)
		return
	}
	reach := daemonReach(dataDir)
	var checked int
	var identity, regressed, never []string
	for _, n := range cur.Nodes {
		if len(n.Listen) == 0 {
			continue
		}
		ev := reach[n.ID]
		for _, ep := range n.Listen {
			checked++
			err := dialPinned(ep, n.TLSSPKI)
			if err == nil {
				continue
			}
			if msg, isID := identityProblem(err); isID {
				identity = append(identity, fmt.Sprintf("%s (%s): %s", ep, n.ID, msg))
				continue
			}
			row := fmt.Sprintf("%s (%s): %v", ep, n.ID, err)
			if last := ev.failures[ep].LastError; last != "" {
				row += "; the daemon's last error: " + last
			}
			if ev.reached {
				regressed = append(regressed, row)
			} else {
				never = append(never, row)
			}
		}
	}
	switch {
	case len(identity) > 0:
		detail := fmt.Sprintf("%d advertised endpoint(s) answered with an identity this roster does not pin: %s. "+
			"Identity is decided on the certificate presented now; an earlier failure, of any kind, is not evidence about it",
			len(identity), strings.Join(identity, "; "))
		if len(regressed) > 0 {
			detail += fmt.Sprintf("; %d more did not answer though this node has reached the peer before: %s",
				len(regressed), strings.Join(regressed, "; "))
		}
		rep.add(name, Fail, "%s", detail)
	case len(regressed) > 0:
		rep.add(name, Fail, "%d of %d advertised endpoint(s) no longer reachable, though this node has reached the peer from here before: %s. "+
			"A peer that answered and does not now is a regression",
			len(regressed), checked, strings.Join(regressed, "; "))
	case len(never) > 0:
		rep.add(name, Warn, "%d of %d advertised endpoint(s) have never been reachable from this node, so their identity was NOT checked: %s; "+
			"never reachable from this node; if it dials us, that is the designed path (mode I_DIAL / THEY_DIAL)",
			len(never), checked, strings.Join(never, "; "))
	case checked == 0:
		rep.add(name, Pass, "no node advertises an endpoint (a pull-only fleet)")
	default:
		rep.add(name, Pass, "%d advertised endpoint(s) reachable, each presented the TLS pin the roster carries", checked)
	}
}

// peerReach is what the running daemon says about one peer: whether this node
// has reached it from here, and the last failure recorded for each endpoint.
type peerReach struct {
	reached  bool
	failures map[string]backoffRow
}

// backoffRow is one endpoint the running daemon reports as failing.
type backoffRow struct {
	LastError string
	Failures  int
}

// daemonReach asks the running daemon what it has proved about each peer.
//
// Reachability is proved only by this node's own successful dial - the peer's
// LastDialOK, or an endpoint's own success. An inbound session (LastContact) is
// not proof: a peer that dials us has proved that we answer it, not that we can
// reach it, and on a NAT'd node those are different facts. No daemon means no
// evidence, not a pass.
func daemonReach(dataDir string) map[string]peerReach {
	out := map[string]peerReach{}
	c, err := localapi.NewClient(dataDir)
	if err != nil {
		return out
	}
	c.HTTP.Timeout = 10 * time.Second
	var peers []localapi.PathInfo
	if err := c.Do("GET", "/local/v1/peers", nil, &peers); err != nil {
		return out
	}
	for _, p := range peers {
		ev := peerReach{failures: map[string]backoffRow{}, reached: p.LastDialOK != ""}
		for _, e := range p.Endpoints {
			if e.LastOK != "" {
				ev.reached = true
			}
			if e.Failures > 0 || e.BackoffUntil != "" || e.LastError != "" {
				ev.failures[e.Endpoint] = backoffRow{LastError: e.LastError, Failures: e.Failures}
			}
		}
		out[p.Peer] = ev
	}
	return out
}

// identityFailure is a dial result that observed an identity: the endpoint
// answered, and what it answered with is not what the roster pins. It is never
// excused by a recorded transport failure.
type identityFailure struct{ err error }

func (e *identityFailure) Error() string { return e.err.Error() }
func (e *identityFailure) Unwrap() error { return e.err }

// identityProblem reports whether err is an identity failure, and its text.
func identityProblem(err error) (string, bool) {
	var id *identityFailure
	if errors.As(err, &id) {
		return id.err.Error(), true
	}
	return "", false
}

func dialPinned(endpoint, spki string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return fmt.Errorf("unusable address %q", endpoint)
	}
	d := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", u.Host, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // the roster pins the SPKI, not a CA
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return &identityFailure{errors.New("the listener presented no certificate")}
			}
			if got := identity.SPKIHash(cs.PeerCertificates[0]); got != spki {
				return &identityFailure{fmt.Errorf("TLS SPKI %s does not match the roster pin %s", got, spki)}
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	return conn.Close()
}

// checkDurability reports the guarantee this node's records have: "full" where
// the platform can sync a directory, "journal-only" where it cannot (Windows),
// in which case a crash may undo the last rename even though the bytes are on
// disk. It never fails. A journal-only platform is a fact about Windows, not a
// fault of this node, and a check that can never pass is a check an operator
// learns to ignore - exactly the check that would then hide a real problem.
func checkDurability(rep *Report) {
	const name = "durability"
	switch d := fsutil.PlatformDurability(); d {
	case fsutil.DurabilityJournalOnly:
		rep.add(name, Warn, "%s: a crash may undo the last rename; the bytes are on disk", d)
	default:
		rep.add(name, Pass, "%s: the bytes, the rename and every created directory are synced", d)
	}
}

func checkStoreIndex(rep *Report, dataDir string) {
	const name = "store_index"
	st, err := store.ReadOnly(dataDir)
	if err != nil {
		rep.add(name, Fail, "the store could not be opened: %v", err)
		return
	}
	problems := st.Problems()
	warnings := st.Warnings()
	nOut, nIn := len(st.ListOut(nil)), len(st.ListIn(nil))
	what := "index (rebuilt from the rows)"
	if fsutil.PlatformDurability() == fsutil.DurabilityJournalOnly {
		what = "journal"
	}
	switch {
	case len(problems) > 0:
		rep.add(name, Fail, "%d state file(s) cannot be read: %s", len(problems), strings.Join(problems, "; "))
	case len(warnings) > 0:
		rep.add(name, Warn, "%s is consistent enough to run, with %d warning(s): %s", what, len(warnings), strings.Join(warnings, "; "))
	default:
		rep.add(name, Pass, "%s consistent with %d outbox and %d inbox row(s)", what, nOut, nIn)
	}
}

// DiskReserve is the headroom a node needs beyond what its queues and retained
// keys already occupy: enough to finish writing what is queued, not just to
// hold it.
const DiskReserve = 64 << 20

// FreeBytes returns the space available to unprivileged writers on the volume
// holding dir. It shares the platform implementation used by the disk check.
func FreeBytes(dir string) (int64, error) { return freeBytes(dir) }

func checkDisk(rep *Report, dataDir string) {
	const name = "disk"
	needed, err := neededBytes(dataDir)
	if err != nil {
		rep.add(name, Fail, "the queues and retained keys could not be sized: %v", err)
		return
	}
	free, err := freeBytes(dataDir)
	if err != nil {
		rep.add(name, Unknown, "free space could not be read: %v", err)
		return
	}
	describe := fmt.Sprintf("free %s, queued and retained data %s", human(free), human(needed))
	switch {
	case free < needed:
		rep.add(name, Fail, "%s: there is not room for what is already queued", describe)
	case free < needed+DiskReserve:
		rep.add(name, Warn, "%s: less than the %s headroom a write needs", describe, human(DiskReserve))
	default:
		rep.add(name, Pass, "%s", describe)
	}
}

// neededBytes sums what the node is holding for the future: every state file
// (outbox rows still to send, inbox rows not yet finished) and every retained
// key. Blobs are excluded because they are content, not queue.
func neededBytes(dataDir string) (int64, error) {
	var total int64
	for _, sub := range []string{
		filepath.Join("state", "outbox"),
		filepath.Join("state", "inbox"),
		filepath.Join("state", "idem"),
		filepath.Join("state", "journal"),
		filepath.Join("state", "enc-keys"),
	} {
		dir := filepath.Join(dataDir, sub)
		ents, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return 0, err
		}
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			total += info.Size()
		}
	}
	return total, nil
}

func checkVersion(rep *Report, dataDir, version string) {
	const name = "binary_version"
	var rec StartRecord
	if err := fsutil.ReadJSON(filepath.Join(dataDir, "state", "start.json"), &rec); err != nil {
		if os.IsNotExist(err) {
			rep.add(name, Unknown, "no successful start is recorded (state/start.json is absent), so there is nothing to compare %s with; restart the daemon once with this binary to record a successful start", version)
			return
		}
		rep.add(name, Fail, "the start record cannot be read: %v", err)
		return
	}
	if rec.Version == "" {
		rep.add(name, Unknown, "the start record names no version")
		return
	}
	if rec.Version != version {
		rep.add(name, Fail, "this binary is %s but the last successful start was %s (%s): restart the service or restore the binary",
			version, rec.Version, rec.At)
		return
	}
	rep.add(name, Pass, "%s, the version recorded at the last successful start (%s)", version, rec.At)
}

// selftestRecord is what `a2a selftest --ceremony` writes to
// <data-dir>/state/selftest.json, as doctor reads it.
type selftestRecord struct {
	OK         bool    `json:"ok"`
	At         string  `json:"at"`
	DurationS  float64 `json:"duration_s"`
	FailedStep string  `json:"failed_step"`
	Error      string  `json:"error"`
	// Version binds the verdict to the build that ran (batch twenty-two,
	// item 2). ExpiresAt says when the pass stops being evidence at all.
	Version string `json:"version,omitempty"`
	// RosterHash is the ceremony's own roster - the chain the experiment
	// built for itself - and is shown as evidence that the experiment was its
	// own. It is never compared with the node's roster: the ceremony is
	// hermetic, so that comparison could never succeed on a node that has a
	// roster (batch thirty-four).
	RosterHash string `json:"roster_hash,omitempty"`
	// DeploymentRosterAtRun is what the ceremony saw around it: the hash of
	// the roster the receiving data directory held at run time, or "none".
	// An observation, never a condition of the verdict (batch thirty-four).
	DeploymentRosterAtRun string `json:"deployment_roster_at_run"`
	ExpiresAt             string `json:"expires_at,omitempty"`
}

// checkSelftest reports the last ceremony self-test as evidence about this
// build, using the one predicate below (batch twenty-six, item 3).
func checkSelftest(rep *Report, dataDir, version, rosterHash string) {
	const name = "ceremony_selftest"
	rec, status, detail := readSelftestRecord(dataDir)
	if rec == nil {
		rep.add(name, status, "%s", detail)
		return
	}
	status, detail = SelfTestVerdict(*rec, version, rosterHash, time.Now())
	rep.add(name, status, "%s", detail)
}

// readSelftestRecord opens the record. A record that is absent, unreadable or
// unparseable is not a verdict about the deployment: it is a WARN with the
// reason, returned with a nil record so the caller does not judge it.
func readSelftestRecord(dataDir string) (*selftestRecord, string, string) {
	b, err := os.ReadFile(filepath.Join(dataDir, "state", "selftest.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, Warn, "no ceremony self-test is recorded; run `a2a selftest --ceremony` before deploying"
		}
		return nil, Warn, fmt.Sprintf("the ceremony self-test record cannot be read: %v", err)
	}
	var rec selftestRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, Warn, fmt.Sprintf("the ceremony self-test record is unreadable: %v", err)
	}
	return &rec, "", ""
}

// SelfTestVerdict is the whole severity rule for a ceremony self-test record,
// in one place, so the doctor check and its tests read the same table. It
// answers one question - did this build prove itself - and says nothing about
// the node's roster (batch thirty-four; the node's own question is the
// separate deployment_roster check):
//
//	no record at all, or one that names
//	no build ................................ WARN
//	    A node may be deployed before anyone has run a ceremony. That is a
//	    gap in the evidence, not a failed deployment.
//	a record for another build .............. WARN, naming both builds
//	    It cannot vouch for what is running now.
//	a record for this build that FAILED ..... FAIL
//	    It is evidence, and the evidence says this build does not work.
//	a pass for this build with no expiry,
//	an unparseable expiry, or a pass that
//	has expired ............................. WARN
//	    It cannot vouch for what runs now; the detail says which it is.
//	a fresh pass for this build ............. PASS
//	    Naming the age, the ceremony's own roster and the deployment it ran
//	    beside - the latter as an observation, not a condition.
//
// Expiry answers "is this pass still evidence", so it weakens a pass. It does
// not rehabilitate a recorded failure: a failure of this build is evidence of
// breakage whether or not its window has closed, and the operator has to see
// it (batch twenty-six).
func SelfTestVerdict(rec selftestRecord, version, rosterHash string, now time.Time) (string, string) {
	switch {
	case rec.Version == "":
		return Warn, "no valid self-test for this deployment: the record names no binary build, so it cannot be tied to the one running now"
	case rec.Version != version:
		return Warn, fmt.Sprintf("no valid self-test for this deployment: a record for build %s, this node runs %s", rec.Version, version)
	}
	own := "the ceremony's own roster (the record names none)"
	if rec.RosterHash != "" {
		own = "the ceremony's own roster " + rec.RosterHash
	}
	seen := "the record does not say which deployment it ran beside"
	switch rec.DeploymentRosterAtRun {
	case "none":
		seen = "no deployment roster was installed when it ran"
	case "":
	default:
		seen = "it ran beside deployment roster " + rec.DeploymentRosterAtRun
	}
	here := "this node holds no roster"
	if rosterHash != "" {
		here = "this node holds " + rosterHash
	}
	if !rec.OK {
		return Fail, fmt.Sprintf("the last ceremony self-test FAILED at step %s at %s under this binary (%s): %s; %s",
			orWord(rec.FailedStep, "unknown"), rec.At, version, orWord(rec.Error, "no error text"), own)
	}
	if rec.ExpiresAt == "" {
		return Warn, "no valid self-test for this deployment: the record carries no expiry, so it cannot vouch for what runs now"
	}
	exp, err := time.Parse(time.RFC3339, rec.ExpiresAt)
	if err != nil {
		return Warn, fmt.Sprintf("no valid self-test for this deployment: the record's expiry %q does not parse", rec.ExpiresAt)
	}
	if !now.Before(exp) {
		return Warn, fmt.Sprintf("no valid self-test for this deployment: the record passed at %s but expired on %s; run `a2a selftest --ceremony` again",
			rec.At, rec.ExpiresAt)
	}
	return Pass, fmt.Sprintf("the last ceremony self-test passed at %s (%.1f s) under binary %s; %s; %s; %s (no roster comparison: this says the build works); it is evidence until %s",
		rec.At, rec.DurationS, version, own, seen, here, rec.ExpiresAt)
}

// checkDeploymentRoster answers the second question the ceremony line used to
// be asked: is this node running the roster it thinks it is? The daemon
// records the identity of the roster it loaded in state/start.json, refreshed
// when a roster is installed while it runs; the roster file on disk is what a
// restart would load. When they differ the node is serving a document that is
// no longer installed - a real, fixable defect that used to be invisible - so
// the check fails and names both hashes. A node that has not joined a chain
// has nothing to compare, and says so (batch thirty-four).
func checkDeploymentRoster(rep *Report, dataDir string, rs *roster.Store) {
	const name = "deployment_roster"
	disk := rosterIdentity(rs)
	if disk == "" {
		// "No roster" and "a roster nobody can verify" are different
		// answers: only the first is a node that has not joined a chain.
		if _, err := os.Stat(filepath.Join(dataDir, "roster", "current.json")); err == nil {
			rep.add(name, Unknown, "a roster file is present but does not verify against the pinned keys; pinned_keys names the reason")
		} else if !os.IsNotExist(err) {
			rep.add(name, Unknown, "the roster file cannot be read: %v", err)
		} else {
			rep.add(name, Pass, "no roster installed (the node has not joined a chain)")
		}
		return
	}
	var rec StartRecord
	if err := fsutil.ReadJSON(filepath.Join(dataDir, "state", "start.json"), &rec); err != nil {
		if os.IsNotExist(err) {
			rep.add(name, Unknown, "no successful start is recorded, so the roster the daemon loaded is unknown (the file on disk is %s); start the daemon once with this build", disk)
			return
		}
		rep.add(name, Unknown, "the start record cannot be read: %v", err)
		return
	}
	if rec.RosterHash == "" {
		rep.add(name, Unknown, "the start record names no roster hash (it was written by an older build), so the roster the daemon loaded is unknown (the file on disk is %s); restart it with this build", disk)
		return
	}
	if rec.RosterHash != disk {
		rep.add(name, Fail, "the daemon loaded roster %s but the roster file on disk is %s: the node is serving a roster that is no longer installed; restart it", rec.RosterHash, disk)
		return
	}
	rep.add(name, Pass, "the running daemon loaded %s, the roster file on disk, at %s", disk, rec.At)
}

func orWord(s, whenEmpty string) string {
	if s == "" {
		return whenEmpty
	}
	return s
}

func human(n int64) string {
	const unit = 1 << 20
	if n >= 1<<30 {
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	}
	if n >= unit {
		return fmt.Sprintf("%.0f MiB", float64(n)/unit)
	}
	return fmt.Sprintf("%d KiB", (n+1023)/1024)
}
