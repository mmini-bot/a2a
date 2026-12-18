// Package selftest runs the roster ceremony end to end on loopback with
// throwaway data directories, and reports one line of evidence per step.
//
// The point is repeatability. Batch fourteen fixed the causes of three live
// rekeying mistakes; what it did not do is make the ceremony itself something
// an operator can run, and re-run, and check against. This package is that: it
// performs the real sequence - generate keys, prepare one document, sign it on
// two "machines" with two different key files, combine, install everywhere,
// refuse a partial signature, start three daemons, move a message and a file
// between every ordered pair, rotate the captain key - and fails at the first
// step that does not hold.
//
// It needs no root and no packet capture, finishes in a couple of minutes, and
// is safe to run before and after a deployment. `a2a doctor` reads the record
// it leaves in <data-dir>/state/selftest.json.
package selftest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/daemon"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/service"
)

// Options configures one ceremony run.
type Options struct {
	// Work is where the throwaway data directories are created. Empty means a
	// fresh temporary directory. A directory named here is never deleted: the
	// run creates one directory of its own inside it (batch twenty-two, item
	// 11).
	Work string
	// Keep leaves the run's work directory in place (for inspection after a
	// failure).
	Keep bool
	// Bin is the a2a binary the three daemons are started from. Empty means
	// the running executable.
	Bin string
	// Version is the build the binary reports (`a2a version`). It is recorded
	// with the verdict: a self-test is evidence for the build it ran under
	// (batch twenty-two, item 2).
	Version string
	// DeploymentRosterHash is the identity of the roster installed in the data
	// directory that receives the record, at the time of the run - or "" when
	// that directory holds none. It is written to the record as an
	// observation (`deployment_roster_at_run`) and nothing more: the ceremony
	// is its own experiment and its verdict is about the build, so doctor
	// never compares this value with the node's roster (batch thirty-four).
	DeploymentRosterHash string
	// DeliverTimeout bounds how long a message may take to arrive. The
	// daemons delay first contact by up to 30 s, so the default is generous
	// but still well inside a couple of minutes for the whole ceremony.
	DeliverTimeout time.Duration
}

// stopWait is how long a daemon has to exit after it has been asked through
// `a2a stop` before the stop is reported as not orderly. It is a variable so a
// test can run the same code path in a fraction of a second (batch twenty-two,
// item 11). Nothing is killed when it expires: a stop that needs a kill is a
// finding, not a fallback (batch thirty-two).
//
// Fifteen seconds, not five. A stop has to flush the store and let in-flight
// requests drain, and five was measured on an idle machine - on a shared CI
// runner running several daemons at once it expires while the daemon is working
// normally, which reported an orderly daemon as a cleanup failure and made
// acceptance fail intermittently. The threshold still catches a daemon that
// ignores the request entirely, which is what it is for; it just no longer
// catches one that is merely busy.
var stopWait = 15 * time.Second

// Validity is how long a recorded verdict is evidence about a deployment. A
// record older than this says what the node could do a week ago, and the node
// has had a deployment since.
const Validity = 7 * 24 * time.Hour

// genesisSeq is the sequence the ceremony's own roster chain starts at. It is
// a property of the ceremony, not of the machine it runs on: every run, on
// every machine, prepares its first document at this sequence with no parent.
// That is why a node at seq 5 and a node at seq 1 run the same experiment
// (batch twenty-seven).
const genesisSeq uint64 = 1

// Step is one line of the verdict: what was checked and the evidence it holds.
type Step struct {
	Name     string `json:"name"`
	OK       bool   `json:"ok"`
	Evidence string `json:"evidence"`
}

// Report is the whole run. It is what gets written to the data directory and
// what `a2a doctor` reads back.
type Report struct {
	OK         bool    `json:"ok"`
	At         string  `json:"at"`
	DurationS  float64 `json:"duration_s"`
	Steps      []Step  `json:"steps"`
	FailedStep string  `json:"failed_step,omitempty"`
	Error      string  `json:"error,omitempty"`
	// Version and ExpiresAt bind the verdict to what it is evidence about:
	// this binary, and a window of time. RosterHash is the ceremony's own
	// roster - the chain it built for itself - and is evidence that the
	// experiment was its own; it is deliberately not the deployment's hash,
	// which is recorded separately as an observation (batch thirty-four).
	Version    string `json:"version,omitempty"`
	RosterHash string `json:"roster_hash,omitempty"`
	// DeploymentRosterAtRun is what the ceremony saw around it: the hash of
	// the roster the receiving data directory held when the run started, or
	// "none" when it held none. It is an observation, not a binding - nothing
	// in the verdict depends on it (batch thirty-four).
	DeploymentRosterAtRun string `json:"deployment_roster_at_run"`
	ExpiresAt             string `json:"expires_at,omitempty"`
	// Work names the directory this run created, kept when Keep is set.
	Work string `json:"work,omitempty"`
}

// RecordPath is where a finished run is recorded for doctor to read.
func RecordPath(dataDir string) string { return filepath.Join(dataDir, "state", "selftest.json") }

// WriteRecord writes rep to RecordPath(dataDir), creating state/ if needed. A
// record that cannot be written is reported but does not undo the verdict: the
// operator still sees the steps on the terminal.
func WriteRecord(dataDir string, rep *Report) error {
	if err := os.MkdirAll(filepath.Join(dataDir, "state"), 0o700); err != nil {
		return err
	}
	_, err := fsutil.WriteJSONAtomic(RecordPath(dataDir), rep, 0o600)
	return err
}

type keySet struct {
	capSK, mateSK, recSK    json.RawMessage
	capPub, matePub, recPub string
	capNextSK               json.RawMessage
	capNextPub              string
}

type node struct {
	id, dir, listen, api string
	keys                 *identity.Keys
	entry                roster.Node
	cmd                  *exec.Cmd
	done                 chan struct{} // closed when cmd has exited
	// exitErr is what Wait returned, written before done is closed. It is the
	// child's own verdict on how it ended: a signal is not an orderly stop.
	exitErr error
	// pid is the child's process id, kept after the handle is released so the
	// cleanup can name a process it is refusing to remove a directory under.
	pid     int
	logPath string
}

type ceremony struct {
	opts  Options
	root  string
	ks    keySet
	nodes []*node
	kr    roster.Keyring
	seq1  []byte
	// ownRoster is the fleet's final roster, signed and installed by the
	// rotation step. The record's roster_hash is its identity (batch
	// thirty-four).
	ownRoster []byte
}

// Run performs the whole ceremony. It returns the report whether or not a step
// failed; the error is non-nil exactly when a step failed, so the caller can
// exit non-zero.
func Run(opts Options) (rep *Report, err error) {
	if opts.DeliverTimeout <= 0 {
		opts.DeliverTimeout = 75 * time.Second
	}
	if opts.Bin == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("find the a2a binary: %w", err)
		}
		opts.Bin = exe
	}
	// The run owns exactly one directory: a fresh temporary one, or one it
	// creates inside the directory the caller named. The caller's directory is
	// never removed, and the run's is removed only after every daemon it
	// started is gone (batch twenty-two, item 11).
	var root string
	if opts.Work == "" {
		d, err := os.MkdirTemp("", "a2a-selftest-")
		if err != nil {
			return nil, err
		}
		root = d
	} else {
		if err := os.MkdirAll(opts.Work, 0o700); err != nil {
			return nil, err
		}
		d, err := os.MkdirTemp(opts.Work, "run-")
		if err != nil {
			return nil, err
		}
		root = d
	}
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	c := &ceremony{opts: opts, root: root}
	started := time.Now()
	rep = &Report{At: started.UTC().Format(time.RFC3339), Work: root, Version: opts.Version,
		DeploymentRosterAtRun: observationOf(opts.DeploymentRosterHash),
		ExpiresAt:             started.Add(Validity).UTC().Format(time.RFC3339)}

	defer func() {
		// Every daemon this run started must be gone before the wipe, and a
		// daemon that will not exit is a finding, not something to ignore
		// while the directory disappears under it.
		if probs := c.stopDaemons(); len(probs) > 0 {
			if err == nil {
				err = fmt.Errorf("cleanup: %s", strings.Join(probs, "; "))
				rep.OK = false
				rep.FailedStep = "cleanup"
				rep.Error = err.Error()
			}
			rep.Steps = append(rep.Steps, Step{Name: "cleanup", OK: false, Evidence: strings.Join(probs, "; ")})
		}
		if !opts.Keep {
			// The workspace is removed only when every child this run started
			// has been waited for: a directory deleted under a live process
			// destroys the evidence the next reader needs (batch twenty-nine,
			// item 4).
			if rerr := c.removeWork(); rerr != nil {
				rep.Steps = append(rep.Steps, Step{Name: "cleanup", OK: false, Evidence: rerr.Error()})
				if err == nil {
					err = rerr
					rep.OK = false
				}
			}
		}
	}()

	steps := []struct {
		name string
		fn   func() (string, error)
	}{
		{"keys-and-nodes", c.stepKeysAndNodes},
		{"two-machine-signing", c.stepTwoMachineSigning},
		{"install-and-agree", c.stepInstallAndAgree},
		{"partial-refused", c.stepPartialRefused},
		{"daemons-and-traffic", c.stepDaemonsAndTraffic},
		{"rotate-captain", c.stepRotateCaptain},
		{"serve-after-rotation", c.stepServeAfterRotation},
	}
	for _, s := range steps {
		ev, serr := s.fn()
		step := Step{Name: s.name, OK: serr == nil, Evidence: ev}
		rep.Steps = append(rep.Steps, step)
		if serr != nil {
			rep.FailedStep = s.name
			rep.Error = serr.Error()
			rep.OK = false
			rep.DurationS = time.Since(started).Seconds()
			rep.RosterHash = c.ownRosterIdentity()
			return rep, fmt.Errorf("ceremony step %s failed: %w", s.name, serr)
		}
	}
	rep.OK = true
	rep.DurationS = time.Since(started).Seconds()
	rep.RosterHash = c.ownRosterIdentity()
	return rep, nil
}

// observationOf is what the record says about the deployment it ran beside:
// the hash it saw, or "none" when the receiving data directory held no roster.
func observationOf(hash string) string {
	if hash == "" {
		return "none"
	}
	return hash
}

// ownRosterIdentity is the identity of the roster the ceremony built for
// itself: the fleet's final roster (after the rotation) when the run got that
// far, and the first document of its own chain when it did not. Either is
// provably not the deployment's - the keys are fresh - which is the point of
// recording it (batch thirty-four).
func (c *ceremony) ownRosterIdentity() string {
	for _, raw := range [][]byte{c.ownRoster, c.seq1} {
		if len(raw) == 0 {
			continue
		}
		if h, err := roster.Hash(raw); err == nil {
			return h
		}
	}
	return ""
}

func (c *ceremony) path(parts ...string) string {
	return filepath.Join(append([]string{c.root}, parts...)...)
}

// signingDir is the ceremony's own data directory for the signing steps. It
// holds no roster, and it lives inside the run's work directory: `roster sign
// --prepare` names it explicitly, so the first document the ceremony prepares
// is the first of its own chain (seq 1, no parent) and not a successor of
// whatever this machine happens to have installed (batch twenty-seven).
func (c *ceremony) signingDir() (string, error) {
	dir := c.path("signing")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// runSigning runs a roster-signing subcommand inside the ceremony's own
// signing directory. Every invocation must name a data directory: with none,
// the CLI resolves one from the host - a live daemon's record, a registered
// unit, the OS default - and the ceremony would prepare and sign on top of
// the deployment's roster. A self-test whose result depends on what this
// machine did before is not evidence (batch twenty-seven).
func (c *ceremony) runSigning(args ...string) (string, error) {
	dir, err := c.signingDir()
	if err != nil {
		return "", err
	}
	return c.run(append(args, "--data-dir", dir)...)
}

// stepKeysAndNodes generates three key sets and initialises three nodes that
// pin all three public keys.
func (c *ceremony) stepKeysAndNodes() (string, error) {
	keysDir := c.path("keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return "", err
	}
	gen := func(name string) (json.RawMessage, string, error) {
		p := filepath.Join(keysDir, name+".key")
		pub, err := identity.GenerateCoordinatorKey(p)
		if err != nil {
			return nil, "", err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, "", err
		}
		return b, pub, nil
	}
	var err error
	if c.ks.capSK, c.ks.capPub, err = gen("captain"); err != nil {
		return "", err
	}
	if c.ks.mateSK, c.ks.matePub, err = gen("mate"); err != nil {
		return "", err
	}
	if c.ks.recSK, c.ks.recPub, err = gen("recovery"); err != nil {
		return "", err
	}
	c.kr = roster.Keyring{Captain: mustSignPub(c.ks.capPub), Mate: mustSignPub(c.ks.matePub), Recovery: mustSignPub(c.ks.recPub)}

	for _, id := range []string{"alpha", "beta", "gamma"} {
		dir := c.path(id)
		listen, err := freeAddr()
		if err != nil {
			return "", err
		}
		api, err := freeAddr()
		if err != nil {
			return "", err
		}
		cfg := &config.Config{
			NodeID: id, Listen: listen, Advertise: "https://" + listen, APIAddr: api,
			CoordinatorKey: c.ks.capPub, MateKey: c.ks.matePub, RecoveryKey: c.ks.recPub,
		}
		if err := config.Init(dir, cfg); err != nil {
			return "", fmt.Errorf("init %s: %w", id, err)
		}
		keys, err := identity.Init(dir, id)
		if err != nil {
			return "", fmt.Errorf("keys for %s: %w", id, err)
		}
		pub := keys.Public()
		n := &node{id: id, dir: dir, listen: listen, api: api, keys: keys,
			logPath: filepath.Join(dir, "daemon.log")}
		n.entry = roster.Node{ID: pub.ID, SignKey: pub.SignKey, EncKey: pub.EncKey, TLSSPKI: pub.TLSSPKI,
			Listen: []string{"https://" + listen}}
		c.nodes = append(c.nodes, n)
	}
	return "3 key sets generated (captain, mate, recovery); 3 nodes initialised (alpha, beta, gamma), each pinning all three public keys", nil
}

// stepTwoMachineSigning prepares one document and signs it with two different
// key files, then combines the shares. The private keys never meet in one
// document, which is the whole point of the ceremony. Each stage is the real
// `a2a roster sign` subcommand, run as a separate process, so the flag wiring
// is exercised too.
func (c *ceremony) stepTwoMachineSigning() (string, error) {
	var entries []roster.Node
	for _, n := range c.nodes {
		entries = append(entries, n.entry)
	}
	unsigned, err := json.Marshal(&roster.Roster{Nodes: entries})
	if err != nil {
		return "", err
	}
	unsignedPath := c.path("roster-unsigned.json")
	if err := os.WriteFile(unsignedPath, unsigned, 0o600); err != nil {
		return "", err
	}
	preparedPath := c.path("prepared.json")
	capSigPath := c.path("captain.sig")
	mateSigPath := c.path("mate.sig")
	signedPath := c.path("roster-1.json")

	if _, err := c.runSigning("roster", "sign", "--prepare", "--in", unsignedPath, "--out", preparedPath); err != nil {
		return "", err
	}
	if _, err := c.runSigning("roster", "sign", "--partial", "--key", c.path("keys", "captain.key"),
		"--in", preparedPath, "--out", capSigPath); err != nil {
		return "", fmt.Errorf("captain share: %w", err)
	}
	if _, err := c.runSigning("roster", "sign", "--partial", "--mate-key", c.path("keys", "mate.key"),
		"--in", preparedPath, "--out", mateSigPath); err != nil {
		return "", fmt.Errorf("mate share: %w", err)
	}
	// The two shares really are over the same bytes: their DocHash must match.
	ps, err := readPartial(capSigPath)
	if err != nil {
		return "", err
	}
	pm, err := readPartial(mateSigPath)
	if err != nil {
		return "", err
	}
	if ps.DocHash != pm.DocHash {
		return "", fmt.Errorf("the two signers signed different documents: %s vs %s", ps.DocHash, pm.DocHash)
	}
	// Combine verifies each share against the public keys pinned by a node's
	// config, exactly as the operator's combine does.
	if _, err := c.run("roster", "sign", "--combine", "--data-dir", c.nodes[0].dir,
		"--in", preparedPath, "--out", signedPath, "--sig", capSigPath+","+mateSigPath); err != nil {
		return "", fmt.Errorf("combine: %w", err)
	}
	signed, err := os.ReadFile(signedPath)
	if err != nil {
		return "", err
	}
	cur, err := roster.Verify(signed, c.kr)
	if err != nil {
		return "", fmt.Errorf("the combined roster does not verify: %w", err)
	}
	// The rule, not a number that happens to be right today: the ceremony's
	// own chain starts at genesisSeq with no parent, on every run, on every
	// machine. A node at seq 5 and a node at seq 1 produce this same first
	// step, and that is the property being tested (batch twenty-seven).
	pair := []roster.Signer{{KeyID: roster.KeyCaptain}, {KeyID: roster.KeyMate}}
	wantEpoch := roster.NextEpoch(nil, pair)
	if cur.Seq != genesisSeq || cur.Prev != "" || cur.Epoch != wantEpoch {
		return "", fmt.Errorf("the ceremony's own roster is seq %d with parent %q, epoch %d; the first document of the ceremony's own chain is seq %d with no parent, epoch %d - the ceremony must not extend the deployment's roster",
			cur.Seq, cur.Prev, cur.Epoch, genesisSeq, wantEpoch)
	}
	if got := strings.Join(cur.Signers, ","); got != "captain,mate" {
		return "", fmt.Errorf("the combined roster is signed by %s, want captain,mate", got)
	}
	c.seq1 = signed
	ev := fmt.Sprintf("prepared seq %d with no parent in the ceremony's own workspace (a2a roster sign --prepare); 2 shares from captain.key and mate.key (both cover %s); combined and verified: seq %d, no parent, epoch %d, signers captain+mate",
		genesisSeq, short(ps.DocHash), cur.Seq, cur.Epoch)
	if c.opts.DeploymentRosterHash != "" {
		ev += fmt.Sprintf("; the deployment's roster (%s) was not extended", short(c.opts.DeploymentRosterHash))
	}
	return ev, nil
}

// installRoster installs one signed roster on one node through the same
// command an operator runs. Calling the store directly would leave the path
// that actually ships untested (batch twenty-two, item 12).
func (c *ceremony) installRoster(n *node, path string) error {
	out, err := c.run("roster", "install", path, "--data-dir", n.dir)
	if err != nil {
		return fmt.Errorf("install on %s: %w (output: %s)", n.id, err, strings.TrimSpace(out))
	}
	return nil
}

// childEnv is the environment every process the ceremony starts gets: an
// allow-list, never the parent's environment. The ceremony exists to prove that
// the nodes it starts talk to each other over loopback and to nothing else;
// inheriting the operator's shell would let a test variable - A2A_FAULT_THIRD_PARTY
// arms a real outbound dial - turn that proof into a self-fulfilling pass
// (batch twenty-nine, item 3). Only what a child needs to run is passed on, and
// the ceremony's own children are given nothing they set themselves.
func (c *ceremony) childEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "HOME", "TMPDIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// run executes the a2a binary's own subcommand as a separate process.
func (c *ceremony) run(args ...string) (string, error) {
	cmd := exec.Command(c.opts.Bin, args...)
	cmd.Env = c.childEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("a2a %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out), nil
}

func readPartial(path string) (roster.PartialSignature, error) {
	var ps roster.PartialSignature
	b, err := os.ReadFile(path)
	if err != nil {
		return ps, err
	}
	err = json.Unmarshal(b, &ps)
	return ps, err
}

// stepInstallAndAgree installs the roster on all three nodes through the same
// command an operator runs (`a2a roster install`) and requires the same
// sequence, epoch and signer set everywhere. Calling the store directly would
// leave the path that actually ships untested (batch twenty-two, item 12).
func (c *ceremony) stepInstallAndAgree() (string, error) {
	var seqs []uint64
	var epochs []uint64
	var signerSets []string
	signedPath := c.path("roster-1.json")
	for _, n := range c.nodes {
		if err := c.installRoster(n, signedPath); err != nil {
			return "", err
		}
		kr, err := (&config.Config{CoordinatorKey: c.ks.capPub, MateKey: c.ks.matePub, RecoveryKey: c.ks.recPub}).Keyring()
		if err != nil {
			return "", err
		}
		rs, err := roster.OpenStoreReadOnly(n.dir, kr)
		if err != nil {
			return "", err
		}
		cur, _ := rs.Current()
		if cur == nil {
			return "", fmt.Errorf("%s installed nothing", n.id)
		}
		seqs = append(seqs, cur.Seq)
		epochs = append(epochs, cur.Epoch)
		signerSets = append(signerSets, strings.Join(cur.Signers, "+"))
	}
	for i := 1; i < len(c.nodes); i++ {
		if seqs[i] != seqs[0] || epochs[i] != epochs[0] || signerSets[i] != signerSets[0] {
			return "", fmt.Errorf("nodes disagree: %s seq %d epoch %d signers %s vs %s seq %d epoch %d signers %s",
				c.nodes[0].id, seqs[0], epochs[0], signerSets[0], c.nodes[i].id, seqs[i], epochs[i], signerSets[i])
		}
	}
	return fmt.Sprintf("roster seq %d epoch %d signed by %s installed identically on alpha, beta and gamma",
		seqs[0], epochs[0], signerSets[0]), nil
}

// stepPartialRefused offers one of the partial signatures as if it were a
// roster: it is refused, and nothing becomes current.
func (c *ceremony) stepPartialRefused() (string, error) {
	// The prepared document from step two, signed by one key: the result is a
	// partial signature, not a roster.
	prepared, err := os.ReadFile(c.path("prepared.json"))
	if err != nil {
		return "", err
	}
	capSK, err := identity.LoadEd25519(c.path("keys", "captain.key"))
	if err != nil {
		return "", err
	}
	share, err := roster.SignPartial(prepared, roster.Signer{KeyID: roster.KeyCaptain, Key: capSK})
	if err != nil {
		return "", err
	}
	if _, err := roster.Verify(share, c.kr); err == nil {
		return "", errors.New("a partial signature was accepted as a roster")
	} else if !strings.Contains(err.Error(), "partial signature") {
		return "", fmt.Errorf("the refusal does not name the partial signature: %v", err)
	}
	// And it cannot be installed either, through the command an operator
	// runs.
	sharePath := c.path("partial-share.json")
	if err := os.WriteFile(sharePath, share, 0o600); err != nil {
		return "", err
	}
	n := c.nodes[0]
	if out, err := c.run("roster", "install", sharePath, "--data-dir", n.dir); err == nil {
		return "", fmt.Errorf("the installer accepted a partial signature: %s", strings.TrimSpace(out))
	}
	kr, _ := (&config.Config{CoordinatorKey: c.ks.capPub, MateKey: c.ks.matePub, RecoveryKey: c.ks.recPub}).Keyring()
	rs, err := roster.OpenStoreReadOnly(n.dir, kr)
	if err != nil {
		return "", err
	}
	if rs.Seq() != 1 {
		return "", fmt.Errorf("the partial signature moved %s to seq %d", n.id, rs.Seq())
	}
	return "a partial signature offered as a roster is refused by name and cannot be installed; the node stays at seq 1", nil
}

type expectation struct {
	id       string
	from     *node
	receiver *node
	text     string // expected plaintext for a message
	blobHash string // expected sha256 for a file
}

// stepDaemonsAndTraffic starts the three daemons and moves a message and a
// file from every node to every other node, checking every one arrives with a
// matching hash.
func (c *ceremony) stepDaemonsAndTraffic() (string, error) {
	// The file step sends paths, and a path attachment is confined to
	// A2A_ATTACH_ROOT (design section 2.8). The ceremony's daemons are given
	// the directory the files are written to, so the step proves the confined
	// path works rather than bypassing it.
	files := c.path("files")
	if err := os.MkdirAll(files, 0o700); err != nil {
		return "", err
	}
	for _, n := range c.nodes {
		if err := c.startDaemon(n); err != nil {
			return "", err
		}
	}
	var want []expectation
	for _, from := range c.nodes {
		cl, err := localapi.NewClient(from.dir)
		if err != nil {
			return "", fmt.Errorf("%s: local API: %w", from.id, err)
		}
		for _, to := range c.nodes {
			if to.id == from.id {
				continue
			}
			text := fmt.Sprintf("selftest %s to %s %s", from.id, to.id, randomHex(8))
			var resp localapi.SendResponse
			if err := cl.Do("POST", "/local/v1/send", &localapi.SendRequest{
				To: to.id, Kind: "msg.text", Text: text, DeadlineS: 300}, &resp); err != nil {
				return "", fmt.Errorf("send %s->%s: %w", from.id, to.id, err)
			}
			want = append(want, expectation{id: resp.MsgID, from: from, receiver: to, text: text})

			body := make([]byte, 4096)
			if _, err := rand.Read(body); err != nil {
				return "", err
			}
			sum := sha256.Sum256(body)
			blobHash := "sha256:" + hex.EncodeToString(sum[:])
			fp := filepath.Join(files, from.id+"-"+to.id+".bin")
			if err := os.WriteFile(fp, body, 0o600); err != nil {
				return "", err
			}
			var fresp localapi.SendResponse
			if err := cl.Do("POST", "/local/v1/send", &localapi.SendRequest{
				To: to.id, Kind: "file", Text: "file " + filepath.Base(fp), Attach: fp, DeadlineS: 300}, &fresp); err != nil {
				return "", fmt.Errorf("send file %s->%s: %w", from.id, to.id, err)
			}
			want = append(want, expectation{id: fresp.MsgID, from: from, receiver: to, blobHash: blobHash})
		}
	}

	// Poll every receiver until each expected message has arrived with the
	// right content and, for a file, the verified blob is on disk.
	if err := c.waitFor(want, ""); err != nil {
		return "", err
	}
	return "6 messages and 6 files across 3 nodes (each node to each other): every one arrived with a matching sha256", nil
}

// diagnoseBudget bounds the evidence a timeout carries. It is a budget of its
// own, never what is left of the delivery window: the diagnosis runs after the
// deadline, where "remaining" is negative and used to become a fresh five
// seconds per request (batch twenty-nine, item 8). A variable so a test can run
// the same path in a fraction of a second.
var diagnoseBudget = 5 * time.Second

// waitFor waits until every expectation has arrived, and never past the
// configured deliver timeout: the bound is enforced by this loop, not only
// written in the documentation (batch twenty-two, item 13). Every request is
// bounded by what is left of ONE absolute deadline - recomputed per request, so
// a later item cannot finish after the deadline and still be counted - and no
// delivery is called a success after that deadline (batch twenty-nine, item 8).
// A timeout returns one line per missing message carrying what the sender and
// the receiver say about it - the peer, the endpoint and the last error -
// because "it did not arrive" sends the operator to the logs with nothing to
// look for.
func (c *ceremony) waitFor(want []expectation, when string) error {
	where := "after " + c.opts.DeliverTimeout.String()
	if when != "" {
		where = when + ": after " + c.opts.DeliverTimeout.String()
	}
	deadline := time.Now().Add(c.opts.DeliverTimeout)
	seen := map[string]bool{}
	for len(seen) < len(want) {
		if !time.Now().Before(deadline) {
			break
		}
		for _, e := range want {
			if seen[e.id] {
				continue
			}
			remaining := time.Until(deadline)
			if remaining <= 0 {
				break
			}
			if err := c.checkArrived(e, remaining); err == nil {
				seen[e.id] = true
			}
		}
		if len(seen) == len(want) {
			break
		}
		sleep := 150 * time.Millisecond
		if r := time.Until(deadline); r < sleep {
			sleep = r
		}
		if sleep > 0 {
			time.Sleep(sleep)
		}
	}
	// A delivery observed after the deadline is not an orderly delivery.
	if len(seen) == len(want) && time.Now().Before(deadline) {
		return nil
	}
	var problems []string
	for _, e := range want {
		if seen[e.id] {
			continue
		}
		problems = append(problems, c.diagnose(e, diagnoseBudget))
	}
	if len(problems) == 0 {
		return fmt.Errorf("%s every message arrived, but only after the deadline: a delivery past the run's own bound is not a success", where)
	}
	return fmt.Errorf("%s these did not arrive:\n  %s", where, strings.Join(problems, "\n  "))
}

// diagnose is the one line a timeout carries for one message that did not
// arrive: what the receiver sees, and what the sender's path evidence says
// about the peer and the endpoint it tried.
func (c *ceremony) diagnose(e expectation, budget time.Duration) string {
	head := fmt.Sprintf("message %s %s->%s", e.id, e.from.id, e.receiver.id)
	if e.blobHash != "" {
		head += " (file)"
	}
	parts := []string{head}
	if cl, err := c.client(e.receiver.dir, budget); err == nil {
		var inbox []localapi.Message
		if err := cl.Do("GET", "/local/v1/inbox?all=1", nil, &inbox); err == nil {
			found := false
			for _, m := range inbox {
				if m.MsgID == e.id {
					found = true
					line := fmt.Sprintf("receiver %s has it in state %s", e.receiver.id, m.State)
					if m.BlobError != "" {
						line += " (blob error: " + m.BlobError + ")"
					}
					parts = append(parts, line)
					break
				}
			}
			if !found {
				parts = append(parts, fmt.Sprintf("receiver %s does not have it in its inbox", e.receiver.id))
			}
		} else {
			parts = append(parts, fmt.Sprintf("receiver %s: local API: %v", e.receiver.id, err))
		}
	} else {
		parts = append(parts, fmt.Sprintf("receiver %s: local API: %v", e.receiver.id, err))
	}
	if cl, err := c.client(e.from.dir, budget); err == nil {
		var pi localapi.PathInfo
		if err := cl.Do("GET", "/local/v1/reach/"+url.PathEscape(e.receiver.id), nil, &pi); err == nil {
			line := fmt.Sprintf("sender %s sees peer %s: mode=%s verdict=%s", e.from.id, e.receiver.id, pi.Mode, pi.Verdict)
			if pi.LastError != "" {
				line += fmt.Sprintf(", last error %q", pi.LastError)
			}
			var eps []string
			for _, ep := range pi.Endpoints {
				e := ep.Endpoint
				if ep.LastError != "" {
					e += fmt.Sprintf(" (%d failure(s), last error %q)", ep.Failures, ep.LastError)
				}
				if ep.BackoffUntil != "" {
					e += " (backing off until " + ep.BackoffUntil + ")"
				}
				eps = append(eps, e)
			}
			if len(eps) > 0 {
				line += "; endpoints: " + strings.Join(eps, ", ")
			}
			parts = append(parts, line)
		}
		var rows []localapi.Status
		if err := cl.Do("GET", "/local/v1/status?msg_id="+url.QueryEscape(e.id), nil, &rows); err == nil && len(rows) == 1 {
			parts = append(parts, fmt.Sprintf("sender %s holds the outbox row in state %s (attempts %d)", e.from.id, rows[0].State, rows[0].Attempts))
		}
	}
	return strings.Join(parts, "; ")
}

// client opens the local API client for a node, bounded by what is left of the
// delivery window so a wedged daemon cannot extend the run past its stated
// bound.
func (c *ceremony) client(dataDir string, remaining time.Duration) (*localapi.Client, error) {
	cl, err := localapi.NewClient(dataDir)
	if err != nil {
		return nil, err
	}
	t := remaining
	if t <= 0 || t > 5*time.Second {
		t = 5 * time.Second
	}
	cl.HTTP.Timeout = t
	return cl, nil
}

func (c *ceremony) checkArrived(e expectation, remaining time.Duration) error {
	cl, err := c.client(e.receiver.dir, remaining)
	if err != nil {
		return err
	}
	var inbox []localapi.Message
	if err := cl.Do("GET", "/local/v1/inbox?all=1", nil, &inbox); err != nil {
		return err
	}
	var m *localapi.Message
	for i := range inbox {
		if inbox[i].MsgID == e.id {
			m = &inbox[i]
			break
		}
	}
	if m == nil {
		return errors.New("not in inbox")
	}
	if e.blobHash == "" {
		if m.State != "ACCEPTED" && m.State != "AVAILABLE" {
			return fmt.Errorf("state %s", m.State)
		}
		if m.Text != e.text {
			return fmt.Errorf("text changed in transit (got %q)", shortLen(m.Text))
		}
		return nil
	}
	if m.State != "AVAILABLE" {
		return fmt.Errorf("file state %s (%s)", m.State, m.BlobError)
	}
	if len(m.Blobs) != 1 || m.Blobs[0].Hash != e.blobHash {
		return fmt.Errorf("blob hash %v, want %s", m.Blobs, e.blobHash)
	}
	bp := blobPath(e.receiver.dir, e.blobHash)
	b, err := os.ReadFile(bp)
	if err != nil {
		return fmt.Errorf("verified blob missing: %w", err)
	}
	sum := sha256.Sum256(b)
	if "sha256:"+hex.EncodeToString(sum[:]) != e.blobHash {
		return errors.New("blob content hash mismatch")
	}
	return nil
}

func sha256Text(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func shortLen(s string) string {
	if len(s) > 40 {
		return s[:37] + "..."
	}
	return s
}

func blobPath(dataDir, hash string) string {
	x := strings.TrimPrefix(hash, "sha256:")
	return filepath.Join(dataDir, "blobs", "sha256", x[:2], x)
}

// stepRotateCaptain pins a successor captain, signs the next roster with it,
// installs it everywhere, and requires that the old captain key no longer
// verifies a roster.
func (c *ceremony) stepRotateCaptain() (string, error) {
	if probs := c.stopDaemons(); len(probs) > 0 {
		return "", fmt.Errorf("stopping the daemons before the rotation: %s", strings.Join(probs, "; "))
	}

	// Generate the successor captain key.
	p := c.path("keys", "captain-next.key")
	nextPub, err := identity.GenerateCoordinatorKey(p)
	if err != nil {
		return "", err
	}
	nextSK, err := identity.LoadEd25519(p)
	if err != nil {
		return "", err
	}
	// Pin the successor and declare the rotation start on every node.
	start := time.Now().UTC().Format(time.RFC3339)
	for _, n := range c.nodes {
		cfg, err := config.Load(n.dir)
		if err != nil {
			return "", err
		}
		cfg.CoordinatorKeyNext = nextPub
		cfg.KeyRotationStart = start
		if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dir, "config.json"), cfg, 0o600); err != nil {
			return "", err
		}
	}

	oldCapSK, err := identity.LoadEd25519(c.path("keys", "captain.key"))
	if err != nil {
		return "", err
	}
	mateSK, err := identity.LoadEd25519(c.path("keys", "mate.key"))
	if err != nil {
		return "", err
	}
	var entries []roster.Node
	for _, n := range c.nodes {
		entries = append(entries, n.entry)
	}
	prev, err := roster.Parse(c.seq1)
	if err != nil {
		return "", err
	}
	signers := []roster.Signer{{KeyID: roster.KeyCaptain, Key: nextSK}, {KeyID: roster.KeyMate, Key: mateSK}}
	nr := &roster.Roster{Nodes: entries}
	nr.Epoch = roster.NextEpoch(prev, signers)
	nr.Recovery = roster.HasRecovery(signers)
	seq2, err := roster.Sign(nr, signers, c.seq1, nil)
	if err != nil {
		return "", fmt.Errorf("sign with the successor: %w", err)
	}
	seq2Path := c.path("roster-2.json")
	if err := os.WriteFile(seq2Path, seq2, 0o600); err != nil {
		return "", err
	}
	c.ownRoster = seq2

	for _, n := range c.nodes {
		if err := c.installRoster(n, seq2Path); err != nil {
			return "", fmt.Errorf("the successor roster: %w", err)
		}
		cfg, err := config.Load(n.dir)
		if err != nil {
			return "", err
		}
		kr, err := cfg.Keyring()
		if err != nil {
			return "", err
		}
		rs, err := roster.OpenStoreReadOnly(n.dir, kr)
		if err != nil {
			return "", err
		}
		cur, _ := rs.Current()
		if cur == nil || cur.Seq != 2 {
			return "", fmt.Errorf("%s did not reach seq 2", n.id)
		}
	}

	// The old captain key must no longer verify a roster that would become
	// current. Sign a seq 3 with it and require the refusal to name the
	// retirement.
	oldSigned, err := roster.Sign(&roster.Roster{Nodes: entries},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: oldCapSK}, {KeyID: roster.KeyMate, Key: mateSK}}, seq2, nil)
	if err != nil {
		return "", err
	}
	n0 := c.nodes[0]
	cfg0, err := config.Load(n0.dir)
	if err != nil {
		return "", err
	}
	kr0, err := cfg0.Keyring()
	if err != nil {
		return "", err
	}
	withRetired, err := roster.AddRetiredPins(n0.dir, kr0)
	if err != nil {
		return "", err
	}
	_, verr := roster.Verify(oldSigned, withRetired)
	if verr == nil {
		return "", errors.New("the retired captain key still verifies a roster")
	}
	if !strings.Contains(verr.Error(), "retired") {
		return "", fmt.Errorf("the refusal does not name the retirement: %v", verr)
	}
	// And the installer will not take it, through the command an operator
	// runs.
	oldPath := c.path("roster-3-old-key.json")
	if err := os.WriteFile(oldPath, oldSigned, 0o600); err != nil {
		return "", err
	}
	if out, err := c.run("roster", "install", oldPath, "--data-dir", n0.dir); err == nil {
		return "", fmt.Errorf("the retired captain key installed a roster: %s", strings.TrimSpace(out))
	}
	return fmt.Sprintf("captain rotated to the successor on all three nodes (seq 2); the retired captain key is refused: %q",
		shorten(verr.Error(), 90)), nil
}

// stepServeAfterRotation starts all three nodes again on the rotated roster,
// runs doctor on each, and moves one message in each direction between every
// pair. A rotation that passes while a node cannot start or cannot reach its
// peers is exactly the failure a ceremony exists to catch: the document
// verified, and the deployment it describes does not work (batch twenty-two,
// item 10).
func (c *ceremony) stepServeAfterRotation() (string, error) {
	for _, n := range c.nodes {
		if err := c.startDaemon(n); err != nil {
			return "", fmt.Errorf("after the rotation, %s does not start: %w", n.id, err)
		}
	}
	var doctorLines []string
	for _, n := range c.nodes {
		out, err := c.run("doctor", "--data-dir", n.dir)
		if err != nil {
			return "", fmt.Errorf("after the rotation, doctor fails on %s: %v\n%s", n.id, err, strings.TrimSpace(out))
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "FAIL") {
				return "", fmt.Errorf("after the rotation, doctor reports a failed check on %s: %s", n.id, strings.TrimSpace(line))
			}
		}
		doctorLines = append(doctorLines, n.id+": clean")
	}
	var want []expectation
	for _, from := range c.nodes {
		cl, err := localapi.NewClient(from.dir)
		if err != nil {
			return "", fmt.Errorf("%s: local API: %w", from.id, err)
		}
		for _, to := range c.nodes {
			if to.id == from.id {
				continue
			}
			text := fmt.Sprintf("after rotation %s to %s %s", from.id, to.id, randomHex(8))
			var resp localapi.SendResponse
			if err := cl.Do("POST", "/local/v1/send", &localapi.SendRequest{
				To: to.id, Kind: "msg.text", Text: text, DeadlineS: 300}, &resp); err != nil {
				return "", fmt.Errorf("after the rotation, send %s->%s: %w", from.id, to.id, err)
			}
			want = append(want, expectation{id: resp.MsgID, from: from, receiver: to, text: text})
		}
	}
	if err := c.waitFor(want, "after the rotation"); err != nil {
		return "", err
	}
	return fmt.Sprintf("all three nodes restarted on roster seq 2 and doctor passes on each (%s); "+
		"6 messages delivered, one in each direction between every pair", strings.Join(doctorLines, ", ")), nil
}

// --- process management ---

// startDaemon starts one node and waits until it is ready. Ready means the
// daemon published its readiness signal after BOTH listeners were bound, and
// that signal names this child - its pid and its process start time, not just
// a file that exists. `GET /peers` alone was not readiness: the peer listener
// could still be binding while the local API answered (batch twenty-nine, item
// 6).
func (c *ceremony) startDaemon(n *node) error {
	lf, err := os.OpenFile(n.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	os.Remove(filepath.Join(n.dir, "run", "api.addr"))
	cmd := exec.Command(c.opts.Bin, "daemon", "--data-dir", n.dir)
	cmd.Env = append(c.childEnv(), "A2A_ATTACH_ROOT="+c.path("files"))
	cmd.Stdout, cmd.Stderr = lf, lf
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", n.id, err)
	}
	n.cmd = cmd
	n.pid = cmd.Process.Pid
	// One goroutine owns Wait; everyone else waits on done. Two Waits on one
	// process race, and cleanup that waits on a second one returns while the
	// daemon is still running (batch twenty-two, item 11). The exit result is
	// kept, not discarded: how a daemon ended is part of the run's verdict
	// (batch twenty-nine, item 6).
	done := make(chan struct{})
	n.done = done
	go func() {
		n.exitErr = cmd.Wait()
		close(done)
	}()
	pid := cmd.Process.Pid
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return fmt.Errorf("%s: daemon exited at start-up: %v\n%s", n.id, n.exitErr, tail(n.logPath, 20))
		default:
		}
		if err := c.ready(n, pid); err == nil {
			// The readiness signal says both listeners are bound; asking the
			// API is what proves the bearer is readable and the daemon serves.
			if _, _, err := c.askPeers(n); err == nil {
				return nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("%s: local API not up after 25 s:\n%s", n.id, tail(n.logPath, 20))
}

// ready checks the daemon's readiness signal against the child it started: the
// signal must exist, name this pid, and name this process's start time. A file
// left by an earlier run names another process and is not readiness.
func (c *ceremony) ready(n *node, pid int) error {
	b, err := os.ReadFile(daemon.ReadyPath(n.dir))
	if err != nil {
		return err
	}
	var rec struct {
		PID     int    `json:"pid"`
		Started string `json:"started"`
		APIAddr string `json:"api_addr"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return err
	}
	if rec.PID != pid {
		return fmt.Errorf("the readiness signal names pid %d, not the daemon started as pid %d", rec.PID, pid)
	}
	start, err := service.ProcessStart(pid)
	if err != nil {
		return err
	}
	if want := start.UTC().Format(time.RFC3339); rec.Started != want {
		return fmt.Errorf("the readiness signal names start time %q, not this process's %q", rec.Started, want)
	}
	return nil
}

func (c *ceremony) askPeers(n *node) ([]localapi.PathInfo, string, error) {
	cl, err := c.client(n.dir, 2*time.Second)
	if err != nil {
		return nil, "", err
	}
	var peers []localapi.PathInfo
	if err := cl.Do("GET", "/local/v1/peers", nil, &peers); err != nil {
		return nil, "", err
	}
	return peers, "", nil
}

// stopDaemons asks every daemon this run started to stop through `a2a stop` -
// the local API's own stop path - and waits for it to exit, with a bound. That
// is the one channel that exists on every platform: Windows has no SIGTERM, so
// a stop that worked on Linux and macOS could not be performed there at all
// (batch thirty-two). It returns one line per daemon whose stop was not
// orderly:
//
//   - the daemon could not be asked (the command is missing, the endpoint
//     refused, or no token is readable): the finding carries the daemon's own
//     words, and the process is NOT killed - a stop that has to be a kill is a
//     failure, not a success (batch twenty-nine, items 4 and 6);
//   - the daemon was asked and did not exit. Its handle is KEPT - never
//     cleared - so the cleanup that follows knows a child has not been waited
//     for and refuses to remove the directory it may still be writing to;
//   - the daemon exited with an error of its own.
//
// There is no signal and no kill here, on any platform, on purpose.
func (c *ceremony) stopDaemons() []string {
	var problems []string
	for _, n := range c.nodes {
		if n.cmd == nil || n.done == nil {
			continue
		}
		pid := n.pid
		out, err := c.stopCommand(n)
		if err != nil {
			problems = append(problems, fmt.Sprintf(
				"%s (pid %d) could not be asked to stop through `a2a stop`: %v; it was not killed, and its process is still unreaped so the workspace will not be removed\n%s",
				n.id, pid, err, strings.TrimSpace(out)))
			continue
		}
		if !waitClosed(n.done, stopWait) {
			problems = append(problems, fmt.Sprintf(
				"%s (pid %d) was asked to stop (%s) and is still running %s later: it was not killed, and its process is still unreaped so the workspace will not be removed",
				n.id, pid, firstLine(out), stopWait))
			continue
		}
		if n.exitErr != nil {
			problems = append(problems, fmt.Sprintf("%s (pid %d) exited with an error of its own: %v", n.id, pid, n.exitErr))
		}
		n.cmd, n.done = nil, nil
	}
	return problems
}

// stopCommand runs `a2a stop --data-dir <node> --no-wait` for one daemon: the
// command an operator runs, so the ceremony tests the path that ships rather
// than a second one the daemon would have to implement for tests. --no-wait
// matters: `a2a stop` on its own waits ten seconds and exits non-zero for a
// daemon that accepted the request and did not go, which cannot be told apart
// from a daemon that could not be asked. The ceremony owns the bound
// (stopWait) and waits on the child it started; the command's exit is only
// the answer to "was the daemon asked".
func (c *ceremony) stopCommand(n *node) (string, error) {
	exe := c.opts.Bin
	if exe == "" {
		if p, err := os.Executable(); err == nil {
			exe = p
		}
	}
	cmd := exec.Command(exe, "stop", "--data-dir", n.dir, "--no-wait")
	cmd.Env = c.childEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("`a2a stop --data-dir %s`: %v", n.dir, err)
	}
	return string(out), nil
}

// firstLine is the one line `a2a stop` prints, for a finding that has to say
// what the daemon was told.
func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "no answer"
	}
	return s
}

// removeWork deletes the run's own directory, and only when every child this
// run started has been waited for. A child whose handle is still held has not
// exited; deleting the directory under it is how a run destroys the evidence
// of the daemon that was still writing (batch twenty-nine, item 4).
func (c *ceremony) removeWork() error {
	for _, n := range c.nodes {
		if n.cmd == nil && n.done == nil {
			continue
		}
		return fmt.Errorf("the workspace %s was kept: daemon %s (pid %d) has not been waited for, and removing the directory it may still be writing to would destroy the evidence",
			c.root, n.id, n.pid)
	}
	return os.RemoveAll(c.root)
}

func waitClosed(ch chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(d):
		return false
	}
}

// --- small helpers ---

var (
	freeAddrMu   sync.Mutex
	freeAddrUsed = map[int]bool{}
)

// freeAddr picks a loopback port from 18000-19999, below the OS ephemeral
// ranges and separate from the acceptance tests' 20000-29999 pool, and never
// hands the same port out twice in this process. net.Listen(":0") returns a port
// from the ephemeral range; when several ceremonies/tests run in parallel
// another outbound socket can take it before the daemon binds, which showed up
// as intermittent "bind: address already in use" in CI.
func freeAddr() (string, error) {
	freeAddrMu.Lock()
	defer freeAddrMu.Unlock()
	start := int(time.Now().UnixNano() % 2000)
	for i := 0; i < 2000; i++ {
		p := 18000 + (start+i)%2000
		if freeAddrUsed[p] {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		_ = ln.Close()
		freeAddrUsed[p] = true
		return fmt.Sprintf("127.0.0.1:%d", p), nil
	}
	return "", errors.New("selftest: no free loopback port in 18000-19999")
}

func mustSignPub(s string) (p []byte) {
	b, err := identity.ParseSignKey(s)
	if err != nil {
		return nil
	}
	return b
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func short(s string) string {
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func tail(path string, lines int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	all := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}
