package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/audit"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/daemon"
	"github.com/mmini-bot/a2a/internal/delegationauditexport"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/opview"
	"github.com/mmini-bot/a2a/internal/peerview"
	"github.com/mmini-bot/a2a/internal/probe"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/service"
	"github.com/mmini-bot/a2a/internal/store"
)

// newFlags returns a flag set with the common --data-dir and --json flags.
func newFlags(name string, stderr io.Writer) (*flag.FlagSet, *string, *bool) {
	fs := flag.NewFlagSet("a2a "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	def := os.Getenv("A2A_DATA_DIR")
	if def == "" {
		def = config.Current()
	}
	dd := fs.String("data-dir", def, "data directory")
	js := fs.Bool("json", false, "JSON output")
	return fs, dd, js
}

// parse accepts flags and positional arguments in any order.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") {
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			continue
		}
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			flags = append(flags, args[i+1])
			i++
		}
	}
	if err := fs.Parse(flags); err != nil {
		return nil, withCode(ExitUsage, err)
	}
	// A command that reads a node and was given no --data-dir describes the
	// instance that is there, and says so in one line (batch twenty-four,
	// item A). A record that looked like the answer and was not is named
	// first, so the fallback has a reason a person can read (batch
	// twenty-five).
	if !noInstanceResolution(fs) {
		inst := resolveFor(fs)
		for _, w := range inst.Warnings {
			fmt.Fprintln(fs.Output(), w)
		}
		if inst.Note != "" {
			fmt.Fprintln(fs.Output(), inst.Note)
		}
	}
	return pos, nil
}

// noInstanceResolution lists the commands that never resolve an instance.
// `init` creates the default instance, `daemon` runs the one it was told to
// run, `service install` and `service uninstall` write and remove the
// registration resolution reads (`service status` does resolve: it asks about
// the node that is installed, not the default path), and `doctor` resolves on
// its own because "no instance" is one of the answers it has to phrase (batch
// twenty-four, item A).
//
// `roster keygen` belongs here for a different reason: it touches no node, and
// its stdout is a public key. Resolution's one line goes to stderr, but a
// caller that captures both streams to read the key (`key=$(a2a roster keygen
// --out k 2>&1)`) would get the line glued to the key - which is how this list
// was found. A command whose stdout is a value does not get resolved here.
func noInstanceResolution(fs *flag.FlagSet) bool {
	name := strings.TrimPrefix(fs.Name(), "a2a ")
	if strings.HasPrefix(name, "service ") {
		return name != "service status"
	}
	// Instance resolution can dial the local API. Inventory must stay offline.
	return name == "init" || name == "daemon" || name == "doctor" || name == "roster keygen" ||
		name == "credential verify-inventory" || name == "protected check" || name == "protected summary"
}

// instancePlan is the plan resolution reads: the running OS, this account and
// its home. A test stages it, so no real unit path on the build host is read.
var instancePlan = func() service.Plan {
	p := service.Plan{OS: runtime.GOOS, UID: os.Getuid()}
	p.Home, _ = os.UserHomeDir()
	if p.Home == "" {
		p.Home = os.Getenv("HOME")
	}
	return p
}

// resolveFor turns "no --data-dir was given" into the node the operator means.
// It sets the flag, so every command that reads the data directory afterwards
// sees the resolved one, and it returns how the answer was reached so the
// caller can say so in one line.
func resolveFor(fs *flag.FlagSet) service.Instance {
	f := fs.Lookup("data-dir")
	if f == nil {
		return service.Instance{Source: service.SourceNone}
	}
	inst := service.Resolve(instancePlan())
	given := flagGiven(fs, "data-dir") || os.Getenv("A2A_DATA_DIR") != ""
	if given {
		// --data-dir wins. Two instances on one host is legitimate; a
		// directory that is not the installed one is stated, not refused.
		inst.Note = ""
		cur := f.Value.String()
		if (inst.Source == service.SourceLive || inst.Source == service.SourceInstalled) &&
			filepath.Clean(inst.Dir) != filepath.Clean(cur) {
			inst.Note = fmt.Sprintf("note: --data-dir %s differs from the installed instance at %s; using %s", cur, inst.Dir, cur)
		}
		return inst
	}
	if inst.Source != service.SourceNone {
		_ = f.Value.Set(inst.Dir)
	}
	return inst
}

// flagGiven reports whether the operator named the flag, as opposed to taking
// the default. A defaulted value cannot be told from a stated one any other
// way.
func flagGiven(fs *flag.FlagSet, name string) bool {
	given := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			given = true
		}
	})
	return given
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func client(dataDir string) (*localapi.Client, error) { return localapi.NewClient(dataDir) }

// clientWithToken reads the bearer from tokenFile when one is named, so a
// service account can use its agent token without read access to api.token.
func clientWithToken(dataDir, tokenFile string) (*localapi.Client, error) {
	if tokenFile == "" {
		return client(dataDir)
	}
	return localapi.NewClientWithToken(dataDir, tokenFile)
}

func runInit(args []string, stdout, stderr io.Writer) error {
	fs, dd, _ := newFlags("init", stderr)
	node := fs.String("node", "", "node id (lowercase)")
	listen := fs.String("listen", "", "peer listener bind address host:port (empty: no listener)")
	adv := fs.String("advertise", "", "listen URL to declare in the roster (default https://<listen>; 'none' for no declaration)")
	api := fs.String("api", localapi.DefaultAddr, "local API address (loopback only)")
	coord := fs.String("coordinator-key", "", "coordinator (captain) public key to pin, ed25519:<hex>")
	mate := fs.String("mate-key", "", "mate public key to pin, ed25519:<hex> (v2 rosters)")
	recovery := fs.String("recovery-key", "", "offline recovery public key to pin, ed25519:<hex> (v2 rosters)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if !identity.ValidNodeID(*node) {
		return usageErr("--node must be a short lowercase id")
	}
	for _, k := range []struct{ flag, val string }{
		{"--coordinator-key", *coord}, {"--mate-key", *mate}, {"--recovery-key", *recovery},
	} {
		if k.val == "" {
			continue
		}
		if _, err := identity.ParseSignKey(k.val); err != nil {
			return usageErr("%s: %v", k.flag, err)
		}
	}
	advertise := *adv
	switch {
	case advertise == "none":
		advertise = ""
	case advertise == "" && *listen != "":
		advertise = "https://" + *listen
	}
	if advertise != "" {
		if u, err := url.Parse(advertise); err != nil || u.Scheme != "https" || u.Host == "" {
			return usageErr("--advertise must be an https:// URL")
		}
	}
	cfg := &config.Config{NodeID: *node, Listen: *listen, Advertise: advertise, APIAddr: *api,
		CoordinatorKey: *coord, MateKey: *mate, RecoveryKey: *recovery}
	if err := config.Init(*dd, cfg); err != nil {
		return withCode(ExitConfig, err)
	}
	k, err := identity.Init(*dd, *node)
	if err != nil {
		return withCode(ExitConfig, err)
	}
	pub := k.Public()
	entry := roster.Node{ID: pub.ID, SignKey: pub.SignKey, EncKey: pub.EncKey, TLSSPKI: pub.TLSSPKI, Listen: []string{}}
	if advertise != "" {
		entry.Listen = []string{advertise}
	}
	// The admission line for the cluster roster: public data only.
	return printJSON(stdout, entry)
}

func runDaemon(args []string, stdout, stderr io.Writer) error {
	fs, dd, _ := newFlags("daemon", stderr)
	asService := fs.Bool("service", false, "run as a Windows service: the Service Control Manager owns the lifecycle (the form `a2a service install` runs). Without it the daemon is a console process, which is how a person debugs a node")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	// Two forms, and the console one must not touch the SCM at all: it is how
	// a human runs a node, and a supervisor call from it would be a second,
	// invisible owner of the same process (batch thirty, item 2).
	if *asService {
		code, err := daemon.RunService(*dd, Version, stderr)
		if err != nil {
			return err
		}
		if code != 0 {
			return withCode(code, errors.New(service.ServiceExitMessage(code)))
		}
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return daemon.Run(ctx, *dd, Version, stderr)
}

func runSend(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("send", stderr)
	var req localapi.SendRequest
	fs.StringVar(&req.To, "to", "", "peer node id, or node/agent")
	fs.StringVar(&req.Kind, "kind", "msg.text", "msg.text | msg.task | msg.reply | knowledge")
	fs.StringVar(&req.Text, "text", "", "payload text")
	textFile := fs.String("text-file", "", "read payload from file ('-' for stdin)")
	tokenFile := fs.String("token-file", "", "bearer file")
	fs.StringVar(&req.ContentType, "content-type", "", "payload content type")
	fs.StringVar(&req.CorrelationID, "corr", "", "correlation id")
	fs.StringVar(&req.InReplyTo, "reply-to", "", "msg_id this answers")
	fs.StringVar(&req.IdempotencyKey, "idem", "", "idempotency key")
	fs.StringVar(&req.FromAgent, "from-agent", "", "sending agent name")
	fs.StringVar(&req.Delegation, "delegation", "", "re-delegation record id this message's data moves under")
	fs.BoolVar(&req.RequirePath, "require-path", false, "fail (exit 3) instead of WAITING_PATH")
	fs.BoolVar(&req.Broadcast, "broadcast", false, "send one signed envelope to every other roster node")
	fs.StringVar(&req.Attach, "attach", "", "file to send as a blob (kind defaults to file)")
	fs.StringVar(&req.DataClass, "data-class", "", "declared payload class: L0, L1, L2 or L3 (L3 sends a reference document only)")
	fs.BoolVar(&req.AllowLongText, "allow-long-text", false, "send text over 8 KiB inline (last-mile receivers may truncate it; prefer --attach or a short text with a pointer)")
	attestRequest := fs.String("attest-request", "", "request admission attestation for a protected send request id (slice 11)")
	abandon := fs.String("abandon", "", "abandon an issuance_outcome_unknown protected send request id (slice 11)")
	resolveID := fs.String("resolve", "", "resolve a protected send request id with an admission attestation (slice 11)")
	resolveAtt := fs.String("resolve-attestation", "", "attestation file for --resolve (slice 11)")
	closeConflict := fs.String("close-conflict", "", "close a protected send conflict after review (slice 11)")
	attestation := fs.String("attestation", "", "attestation file for --resolve (alias of --resolve-attestation)")
	actionReason := fs.String("reason", "", "reason code for --abandon, --resolve or --close-conflict")
	attestOut := fs.String("out", "", "output file for --attest-request (default protected/attestation-request.json)")
	deadline := fs.Duration("deadline", 24*time.Hour, "deadline, e.g. 60s, 2h")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	action := ""
	switch {
	case *attestRequest != "":
		action = "attest-request"
	case *abandon != "":
		action = "abandon"
	case *resolveID != "":
		action = "resolve"
	case *closeConflict != "":
		action = "close-conflict"
	}
	if *attestation != "" {
		*resolveAtt = *attestation
	}
	if action != "" {
		mode, merr := protectedModeForDataDir(*dd)
		if merr != nil {
			return withCode(ExitRejected, merr)
		}
		switch mode {
		case delegationprovisioning.ModeContained:
		case delegationprovisioning.ModeReleased:
			if action != "close-conflict" {
				return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: mode})
			}
		case delegationprovisioning.ModeRetired:
			return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: mode})
		case delegationprovisioning.ModeProvisioning:
			return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: mode})
		case delegationprovisioning.ModeUnprovisioned, delegationprovisioning.ModeNormal, "":
		default:
			return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: mode})
		}
		reqID := map[string]string{
			"attest-request": *attestRequest,
			"abandon":        *abandon,
			"resolve":        *resolveID,
			"close-conflict": *closeConflict,
		}[action]
		if reqID == "" {
			return usageErr("send --%s requires a request id", action)
		}
		return runProtectedSendAction(*dd, action, reqID, *actionReason, *resolveAtt, *attestOut, stdout, stderr, *js)
	}
	if req.To == "" && !req.Broadcast {
		return usageErr("--to is required (or --broadcast)")
	}
	if req.Broadcast && req.To == "" {
		req.To = "*"
	}
	if req.Attach != "" {
		abs, err := filepath.Abs(req.Attach)
		if err != nil {
			return err
		}
		req.Attach = abs
		if req.Kind == "msg.text" {
			req.Kind = "file"
		}
	}
	if *textFile != "" {
		var b []byte
		var err error
		if *textFile == "-" {
			b, err = io.ReadAll(os.Stdin)
		} else {
			b, err = os.ReadFile(*textFile)
		}
		if err != nil {
			return err
		}
		req.Text = string(b)
	}
	req.DeadlineS = int64(deadline.Seconds())
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	// ARCH-383: a send names its sender so from_agent is never left as the
	// legacy operator. A scoped bearer (agent or human) already names one;
	// without --token-file, --from-agent selects that bearer under
	// run/agents or run/humans. The operator bearer cannot send as anyone
	// else (AGENT_SCOPE), so it is not a fallback.
	if *tokenFile == "" {
		name := strings.TrimSpace(req.FromAgent)
		if name == "" {
			return usageErr("--from-agent is required (or pass --token-file): name the agent or human sending the message")
		}
		if !agenttok.ValidAgent(name) && !agenttok.ValidHumanID(name) {
			return usageErr("--from-agent %q is not a usable agent or human id", name)
		}
		for _, scope := range []string{"agents", "humans"} {
			cand := filepath.Join(*dd, "run", scope, name+".token")
			if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
				*tokenFile = cand
				break
			}
		}
		if *tokenFile == "" {
			return usageErr("no bearer for --from-agent %q under %s/run/{agents,humans}: pass --token-file or check `a2a agent list`", name, *dd)
		}
		c, err = clientWithToken(*dd, *tokenFile)
		if err != nil {
			return err
		}
	}
	if req.Attach != "" {
		c.HTTP.Timeout = 10 * time.Minute // the daemon hashes and stores the file first
	}
	var resp localapi.SendResponse
	if err := c.Do("POST", "/local/v1/send", &req, &resp); err != nil {
		// A repeated --idem whose body is not the one already queued must say
		// so, and must still name the original message. The row is unchanged.
		var le *localapi.Error
		if errors.As(err, &le) && le.Code == localapi.CodeConflict && le.MsgID != "" {
			if *js {
				if jerr := printJSON(stdout, le); jerr != nil {
					return jerr
				}
				return withCode(ExitError, errPrinted)
			}
			fmt.Fprintln(stdout, le.MsgID)
		}
		return err
	}
	if *js {
		return printJSON(stdout, resp)
	}
	if len(resp.Recipients) > 0 {
		for _, rc := range resp.Recipients {
			fmt.Fprintf(stdout, "%s %s %s\n", rc.MsgID, rc.Peer, rc.State)
		}
		for _, sk := range resp.Skipped {
			fmt.Fprintf(stderr, "skipped %s: %s: %s\n", sk.Peer, sk.Code, sk.Message)
		}
		return nil
	}
	fmt.Fprintln(stdout, resp.MsgID)
	if resp.State != "QUEUED" {
		fmt.Fprintf(stderr, "state %s (mode %s: %s), deadline %s\n", resp.State, resp.Path.Mode, resp.Path.Reason, resp.Deadline)
	}
	return nil
}

func runBlob(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a blob put <file> | a2a blob get <sha256:hash> <dest> | a2a blob gc [--apply]")
	}
	sub, args := args[0], args[1:]
	fs, dd, js := newFlags("blob "+sub, stderr)
	apply := fs.Bool("apply", false, "delete unreferenced blobs; default is a dry run")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	c.HTTP.Timeout = 10 * time.Minute
	var ref localapi.BlobRef
	switch {
	case sub == "put" && len(pos) == 1:
		abs, err := filepath.Abs(pos[0])
		if err != nil {
			return err
		}
		err = c.Do("POST", "/local/v1/blob/put", &localapi.BlobPutRequest{Path: abs}, &ref)
		if err != nil {
			return err
		}
	case sub == "get" && len(pos) == 2:
		abs, err := filepath.Abs(pos[1])
		if err != nil {
			return err
		}
		if err := c.Do("POST", "/local/v1/blob/get", &localapi.BlobGetRequest{Hash: pos[0], Dest: abs}, &ref); err != nil {
			return err
		}
	case sub == "gc" && len(pos) == 0:
		var out map[string]any
		if err := c.Do("POST", "/local/v1/blob/gc", map[string]any{"apply": *apply}, &out); err != nil {
			return err
		}
		if *js {
			return printJSON(stdout, out)
		}
		fmt.Fprintf(stdout, "apply=%v candidates=%v candidate_bytes=%v removed=%v freed_bytes=%v young=%v\n",
			out["apply"], out["candidates"], out["candidate_bytes"], out["removed"], out["freed_bytes"], out["skipped_young"])
		return nil
	default:
		return usageErr("usage: a2a blob put <file> | a2a blob get <sha256:hash> <dest> | a2a blob gc [--apply]")
	}
	if *js {
		return printJSON(stdout, ref)
	}
	fmt.Fprintln(stdout, ref.Hash, ref.Size, ref.Name)
	return nil
}

// waitDuration accepts both spellings a person types for --wait: a duration
// ("20s", "1m") and a bare number of seconds ("20").
func waitDuration(s string) (time.Duration, error) {
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	secs, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("want a duration (20s) or a number of seconds")
	}
	return time.Duration(secs) * time.Second, nil
}

func runInbox(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("inbox", stderr)
	agent := fs.String("agent", "", "only messages for this agent (plus node-wide ones)")
	all := fs.Bool("all", false, "include taken, completed and expired messages")
	stale := fs.Bool("stale", false, "only messages unacknowledged longer than the backlog threshold, oldest first")
	wait := fs.String("wait", "", "block until a matching message exists, or this long (e.g. 20s; capped at 60s)")
	tokenFile := fs.String("token-file", "", "bearer file")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	q := url.Values{}
	if *agent != "" {
		q.Set("agent", *agent)
	}
	switch {
	case *stale:
		// Delivered and never read (batch twenty-four, item B): the rows past
		// the same threshold doctor warns about, oldest first.
		q.Set("stale", "1")
	case *all:
		q.Set("all", "1")
	}
	// The wait is in whole seconds because the daemon's clock is the one that
	// decides; a fraction rounds up, so `--wait 500ms` still asks for a poll
	// rather than for no wait at all.
	waitS := 0
	if *wait != "" {
		d, err := waitDuration(*wait)
		if err != nil || d <= 0 {
			return usageErr("--wait %q: want a duration above zero, e.g. 5s or 1m", *wait)
		}
		waitS = localapi.ClampInboxWaitS(int((d + time.Second - 1) / time.Second))
		q.Set("wait", strconv.Itoa(waitS))
		// The daemon holds the connection for the whole wait, so the client's
		// own timeout has to outlast it or the wait would look like a dead
		// daemon a few seconds early.
		c.HTTP.Timeout = time.Duration(waitS)*time.Second + time.Minute
	}
	var res []localapi.Message
	timedOut := false
	if waitS > 0 {
		var wr localapi.InboxWaitResponse
		if err := c.Do("GET", "/local/v1/inbox?"+q.Encode(), nil, &wr); err != nil {
			return err
		}
		res, timedOut = wr.Messages, wr.TimedOut
	} else if err := c.Do("GET", "/local/v1/inbox?"+q.Encode(), nil, &res); err != nil {
		return err
	}
	if *js {
		if waitS > 0 {
			// A waiter gets the mark with the list: an empty array alone
			// cannot say whether nothing arrived or nothing matched.
			if res == nil {
				res = []localapi.Message{}
			}
			return printJSON(stdout, localapi.InboxWaitResponse{Messages: res, TimedOut: timedOut})
		}
		return printJSON(stdout, res)
	}
	if timedOut {
		// stdout keeps the shape it always had - the (empty) list - and the
		// human is told why it is empty on stderr.
		fmt.Fprintf(stderr, "no matching message within %s\n", *wait)
	}
	if *stale {
		tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "MSG_ID	FROM	KIND	STATE	READABLE	AGE")
		for _, m := range res {
			fmt.Fprintf(tw, "%s	%s	%s	%s	%s	%s\n", m.MsgID, m.From, m.Kind, m.State,
				m.ReadableAt, opview.FormatAge(time.Duration(m.AgeS)*time.Second))
		}
		return tw.Flush()
	}
	tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "MSG_ID\tFROM\tKIND\tSTATE\tTEXT")
	for _, m := range res {
		t := m.Text
		if len(t) > 60 {
			t = t[:57] + "..."
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%q\n", m.MsgID, m.From, m.Kind, m.State, t)
	}
	return tw.Flush()
}

func runAck(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("ack", stderr)
	claim := fs.String("claim-id", "", "per-row claim id")
	claimOnly := fs.Bool("claim-only", false, "check the claim without taking an AVAILABLE row")
	tokenFile := fs.String("token-file", "", "bearer file")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("usage: a2a ack <msg_id> [--claim-id <uuid>] [--claim-only]")
	}
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	var m localapi.Message
	if err := c.Do("POST", "/local/v1/ack", &localapi.AckRequest{MsgID: pos[0], ClaimID: *claim, ClaimOnly: *claimOnly}, &m); err != nil {
		if *js {
			var e *localapi.Error
			if errors.As(err, &e) && (e.Code == localapi.CodeNotFound || e.Code == localapi.CodeConflict) {
				status := http.StatusNotFound
				if e.Code == localapi.CodeConflict {
					status = http.StatusConflict
				}
				return printJSON(stdout, map[string]any{"status": status, "code": e.Code})
			}
		}
		return err
	}
	if *js {
		return printJSON(stdout, m)
	}
	fmt.Fprintln(stdout, m.MsgID, m.State)
	return nil
}

func runComplete(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("complete", stderr)
	outcome := fs.String("outcome", "done", "done | failed | rejected")
	text := fs.String("text", "", "short outcome text")
	claim := fs.String("claim-id", "", "per-row claim id")
	tokenFile := fs.String("token-file", "", "bearer file")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("usage: a2a complete <msg_id> --outcome done|failed|rejected [--text ...] [--claim-id <uuid>]")
	}
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	var m localapi.Message
	if err := c.Do("POST", "/local/v1/complete", &localapi.CompleteRequest{MsgID: pos[0], Outcome: *outcome, Text: *text, ClaimID: *claim}, &m); err != nil {
		if *js {
			var e *localapi.Error
			if errors.As(err, &e) && (e.Code == localapi.CodeNotFound || e.Code == localapi.CodeConflict ||
				e.Code == localapi.CodeAlreadyCompleted) {
				status := http.StatusConflict
				if e.Code == localapi.CodeNotFound {
					status = http.StatusNotFound
				}
				return printJSON(stdout, map[string]any{"status": status, "code": e.Code})
			}
			// An L3 completion refusal is a policy answer, not a fault. The
			// responder reads the status and code to decide whether the row is
			// still TAKEN, while the exit code stays 8 for an adapter (SPEC 9).
			if errors.As(err, &e) && e.Code == localapi.CodeL3PayloadForbidden {
				if perr := printJSON(stdout, map[string]any{
					"status": http.StatusUnprocessableEntity, "code": e.Code}); perr != nil {
					return perr
				}
				return withCode(ExitPolicyRefused, errPrinted)
			}
		}
		return err
	}
	if *js {
		return printJSON(stdout, m)
	}
	fmt.Fprintln(stdout, m.MsgID, m.State)
	return nil
}

func runWhoami(args []string, stdout, stderr io.Writer) error {
	fs, dd, _ := newFlags("whoami", stderr)
	tokenFile := fs.String("token-file", "", "bearer file")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	var who localapi.Whoami
	if err := c.Do("GET", "/local/v1/whoami", nil, &who); err != nil {
		return err
	}
	return printJSON(stdout, who)
}

// requiredBoolFlag is a flag.Value that never implements IsBoolFlag: the flag
// package therefore consumes the next argument (or the =value form), so a bare
// --enabled is a usage error and can never silently parse as true.
type requiredBoolFlag struct {
	set   bool
	value bool
}

func (b *requiredBoolFlag) String() string {
	if !b.set {
		return ""
	}
	if b.value {
		return "true"
	}
	return "false"
}

func (b *requiredBoolFlag) Set(s string) error {
	switch s {
	case "true":
		b.value = true
	case "false":
		b.value = false
	default:
		return fmt.Errorf("must be true or false, got %q", s)
	}
	b.set = true
	return nil
}

// runStatusRule implements `a2a status rule --enabled=false|true`, the
// emergency stop/clear switch for the protected delegation status rule on I.
func runStatusRule(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("status rule", stderr)
	var enabled requiredBoolFlag
	fs.Var(&enabled, "enabled", "explicit boolean value true or false (enable or disable the installed status rule)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("unexpected positional argument %q", pos[0])
	}
	if !enabled.set {
		return usageErr("--enabled=true|false is required")
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	var res localapi.DelegationStatusRuleResponse
	if err := c.Do("POST", "/local/v1/delegation/status/rule",
		&localapi.DelegationStatusRuleRequest{Enabled: enabled.value}, &res); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, res)
	}
	fmt.Fprintf(stdout, "rule_enabled: %t\nrevocation_sequence: %d\n", res.Enabled, res.RevocationSequence)
	return nil
}

func runStatus(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "rule" {
		return runStatusRule(args[1:], stdout, stderr)
	}
	fs, dd, js := newFlags("status", stderr)
	corr := fs.String("corr", "", "only this correlation id")
	all := fs.Bool("all", false, "include receipt envelopes")
	idem := fs.String("idem", "", "look up one answer by its idempotency key")
	tokenFile := fs.String("token-file", "", "bearer file")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	if *idem != "" {
		var one localapi.IdemStatus
		if err := c.Do("GET", "/local/v1/status?idem="+url.QueryEscape(*idem), nil, &one); err != nil {
			return err
		}
		if *js {
			return printJSON(stdout, one)
		}
		if one.Status != http.StatusOK {
			fmt.Fprintln(stdout, "NOT_FOUND")
			return nil
		}
		fmt.Fprintln(stdout, one.MsgID, one.ReplyTo)
		return nil
	}
	q := url.Values{}
	if len(pos) > 0 {
		q.Set("msg_id", pos[0])
	}
	if *corr != "" {
		q.Set("corr", *corr)
	}
	if *all {
		q.Set("all", "1")
	}
	var res []localapi.Status
	if err := c.Do("GET", "/local/v1/status?"+q.Encode(), nil, &res); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, res)
	}
	tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "MSG_ID\tPEER\tKIND\tSTATE\tATTEMPTS\tRECEIPTS\tDEADLINE")
	for _, s := range res {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", s.MsgID, s.Peer, s.Kind, s.State, s.Attempts,
			strings.Join(s.ReceiptStages, ","), s.Deadline)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, s := range res {
		if s.State == "WAITING_PATH" {
			why := s.WaitingReason
			if why == "" {
				why = s.Reason
			}
			fmt.Fprintf(stdout, "WAITING %s to %s: %s\n", s.MsgID, s.Peer, why)
		}
	}
	for _, s := range res {
		if s.HubCustody {
			fmt.Fprintf(stdout, "HUB    %s to %s: custody at %s\n", s.MsgID, s.Peer, s.HubDepositedAt)
		}
		if s.HubNext != "" {
			fmt.Fprintf(stdout, "RETRY  %s to %s: next hub deposit %s\n", s.MsgID, s.Peer, s.HubNext)
		}
	}
	// File messages whose blob is not moving, in either direction.
	for _, s := range res {
		if s.BlobWait != "" {
			label := "BLOB   "
			if s.State == "BLOB_WAITING" {
				label = "STUCK  "
			}
			fmt.Fprintf(stdout, "%s%s to %s: %s for %ds: %s\n", label, s.MsgID, s.Peer, s.State, s.BlobWaitAgeS, s.BlobWait)
		}
	}
	var in []localapi.Message
	if err := c.Do("GET", "/local/v1/inbox?all=1", nil, &in); err == nil {
		for _, m := range in {
			if m.BlobWait == "" {
				continue
			}
			label := "BLOB   "
			if m.State == "BLOB_WAITING" {
				label = "STUCK  "
			}
			fmt.Fprintf(stdout, "%s%s from %s (incoming): %s for %ds: %s\n", label, m.MsgID, m.From, m.State, m.BlobWaitAgeS, m.BlobWait)
		}
	}
	return nil
}

// printPeers is the one-line-per-peer table. REFUSED counts requests this
// sender had refused over its per-sender budget since the daemon started
// (`-` when none); the time of the last one is in `a2a peers --json`. A sender
// with a growing count is being throttled, not unreachable: the two are
// different problems and must not look alike (SPEC 3).
func printPeers(stdout io.Writer, res []localapi.PathInfo) error {
	tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PEER	MODE	VERDICT	EVIDENCE_AGE	PENDING	ENDPOINTS	DURABILITY	REFUSED	REASON")
	for _, p := range res {
		refused := "-"
		if p.QuotaRefused > 0 {
			refused = strconv.FormatInt(p.QuotaRefused, 10)
		}
		fmt.Fprintf(tw, "%s	%s	%s	%ds	%d	%s	%s	%s	%s\n", p.Peer, p.Mode, p.Verdict, p.EvidenceAgeS, p.OutboxPending,
			endpointSummary(p.Endpoints), p.Durability, refused, p.Reason)
	}
	return tw.Flush()
}

// endpointSummary is the ENDPOINTS column: how many endpoints a peer has when
// none of them is failing, and otherwise only the failing ones, each with its
// consecutive failures and when it may be tried again. The full per-endpoint
// state is in `a2a peers --json`.
func endpointSummary(eps []localapi.EndpointInfo) string {
	var failing []string
	for _, e := range eps {
		if e.Failures == 0 {
			continue
		}
		due := e.BackoffUntil
		if due == "" {
			due = "now"
		}
		failing = append(failing, fmt.Sprintf("%s failures=%d due=%s", e.Endpoint, e.Failures, due))
	}
	if len(failing) == 0 {
		return fmt.Sprintf("%d, none failing", len(eps))
	}
	return fmt.Sprintf("%d of %d failing: %s", len(failing), len(eps), strings.Join(failing, "; "))
}

func runPeers(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("peers", stderr)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	var res []localapi.PathInfo
	if err := c.Do("GET", "/local/v1/peers", nil, &res); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, res)
	}
	if err := printPeers(stdout, res); err != nil {
		return err
	}
	// One line a script can read without parsing the table: delivered and
	// never acknowledged is otherwise invisible (batch twenty-four, item B).
	return printBacklog(stdout, c)
}

// printBacklog is the peers summary line. A daemon that does not serve the
// endpoint says so in the line rather than failing a working command.
func printBacklog(stdout io.Writer, c *localapi.Client) error {
	var b opview.Backlog
	if err := c.Do("GET", "/local/v1/backlog", nil, &b); err != nil {
		fmt.Fprintf(stdout, "backlog: unknown (%v)\n", err)
		return nil
	}
	fmt.Fprintln(stdout, opview.Summary(b))
	return nil
}

func runFleet(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("fleet", stderr)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	var res []localapi.PathInfo
	if err := c.Do("GET", "/local/v1/peers", nil, &res); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, res)
	}
	sym := map[string]string{"DUPLEX": "<->", "I_DIAL": "->", "THEY_DIAL": "<-", "NO_PATH_DECLARED": "--", "NO_PATH_MEASURED": "??"}
	tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TO\tMODE\t\tPEER_ROSTER_SEQ\tVERDICT")
	for _, p := range res {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", p.Peer, sym[p.Mode], p.Mode, p.PeerRosterSeq, p.Verdict)
	}
	fmt.Fprintln(tw, "(this node's row only; merging peers' witness tables is not built yet)")
	return tw.Flush()
}

func runReach(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("reach", stderr)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("usage: a2a reach <peer>")
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	var p localapi.PathInfo
	if err := c.Do("GET", "/local/v1/reach/"+url.PathEscape(pos[0]), nil, &p); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, p)
	}
	return printPeers(stdout, []localapi.PathInfo{p})
}

func runHealth(args []string, stdout, stderr io.Writer) error {
	fs, dd, _ := newFlags("health", stderr)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	var h map[string]any
	if err := c.Do("GET", "/local/v1/health", nil, &h); err != nil {
		return err
	}
	printJSON(stdout, h)
	if ok, _ := h["ok"].(bool); !ok {
		return withCode(ExitError, errors.New("no peer has observed this host within 3 probe intervals"))
	}
	return nil
}

// runStop asks the running daemon to perform its orderly stop through the local
// API, then waits, bounded, for the process that answered to be gone. It never
// escalates to a kill: a stop that needs one is a finding for the operator, not
// a command's quiet fallback (batch thirty-two).
func runStop(args []string, stdout, stderr io.Writer) error {
	fs, dd, _ := newFlags("stop", stderr)
	wait := fs.Duration("wait", 10*time.Second, "how long to wait for the process to exit")
	noWait := fs.Bool("no-wait", false, "return once the daemon has accepted the stop; the caller owns the bound")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	start := time.Now()
	hdr, err := c.DoResponse("POST", "/local/v1/stop", nil, nil)
	if err != nil {
		return err
	}
	pid, _ := strconv.Atoi(hdr.Get(localapi.HeaderPID))
	// --no-wait is for a caller with its own bound (the ceremony, which waits
	// on the child it started): the command's exit says whether the daemon was
	// asked, and the caller decides whether it then went. Without it a daemon
	// that was asked and did not go exits non-zero, which reads exactly like a
	// daemon that could not be asked at all.
	if *noWait {
		fmt.Fprintf(stdout, "asked the daemon (pid %d) to stop; not waiting (--no-wait)\n", pid)
		return nil
	}
	if err := waitForExit(c.Addr, pid, *wait); err != nil {
		if pid > 0 {
			return fmt.Errorf("the daemon (pid %d) accepted the stop request but %v; it was not killed", pid, err)
		}
		return fmt.Errorf("the daemon accepted the stop request but %v; it was not killed", err)
	}
	fmt.Fprintf(stdout, "asked the daemon (pid %d) to stop; it exited after %d ms\n", pid, time.Since(start).Milliseconds())
	return nil
}

// waitForExit waits, bounded, for the daemon that answered to be gone. The
// process is the evidence when the daemon named one (the A2A-Pid header); the
// address is the fallback for a daemon that predates the header.
func waitForExit(addr string, pid int, within time.Duration) error {
	start := time.Now()
	for {
		if processGone(addr, pid) {
			return nil
		}
		if time.Since(start) > within {
			return fmt.Errorf("is still running after %s", within)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// processGone reports whether the daemon that answered is no longer there. Two
// facts are used, and either is enough: the pid no longer exists, or the
// loopback address no longer accepts a connection. The address is the daemon's
// own door - nothing answering means it has stopped serving - and the pid adds
// the one thing the address cannot show.
func processGone(addr string, pid int) bool {
	if pid > 0 {
		if _, err := service.ProcessStart(pid); errors.Is(err, service.ErrNoSuchProcess) {
			return true
		}
	}
	conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err != nil {
		return true
	}
	conn.Close()
	return false
}

func runRoster(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a roster keygen|sign|install|rebaseline|show|verify|human|agent|agents ...")
	}
	sub, args := args[0], args[1:]
	fs, dd, js := newFlags("roster "+sub, stderr)
	switch sub {
	case "keygen":
		out := fs.String("out", "", "coordinator key file to create")
		passFile := fs.String("passphrase-file", "", "encrypt the key with the passphrase in this file (scrypt + XChaCha20-Poly1305); without it the key is a plaintext PKCS8 PEM")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if *out == "" {
			return usageErr("--out is required")
		}
		var pub string
		var err error
		if *passFile != "" {
			pass, perr := readPassphraseFile(*passFile)
			if perr != nil {
				return perr
			}
			pub, err = identity.GenerateCoordinatorKeyEncrypted(*out, pass)
		} else {
			pub, err = identity.GenerateCoordinatorKey(*out)
		}
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, pub)
		return nil
	case "sign":
		key := fs.String("key", "", "Captain (coordinator) private key file")
		mate := fs.String("mate-key", "", "Mate private key file")
		offline := fs.String("offline-key", "", "offline recovery private key file: a recovery roster with --mate-key, the emergency roster with --key")
		in := fs.String("in", "", "unsigned roster JSON ({\"nodes\":[...]})")
		out := fs.String("out", "", "signed roster output")
		prev := fs.String("prev", "", "signed roster being superseded (default: current roster of --data-dir, if any)")
		prepare := fs.Bool("prepare", false, "fill seq, prev and issued_at and write the document, signing nothing (the two-party ceremony needs one prepared file)")
		partial := fs.Bool("partial", false, "sign one key's share of a prepared v2 document; write a signature file, not a roster")
		combine := fs.Bool("combine", false, "assemble the --sig files over --in into --out, verifying each signature")
		sigList := fs.String("sig", "", "comma-separated partial signature files for --combine (at least two)")
		downgrade := fs.String("downgrade-to", "", "v1: write the older one-signature envelope deliberately (refused unless this node holds no roster)")
		keyPass := fs.String("key-passphrase-file", "", "passphrase file for an encrypted private key (required when the key file is passphrase-encrypted)")
		failover := fs.Bool("failover", false, "sign while the Captain is unavailable; the roster carries the failover note")
		reason := fs.String("reason", "", "why this node signs while the Captain is unavailable (required with --failover)")
		lastSeen := fs.String("captain-last-seen", "", "RFC3339 time for the failover note only (default: this node's latest contact with the Captain)")
		unverified := fs.Bool("unverified-contact", false, "deprecated, has no effect. Failover requires a live SILENT verdict and 30 minutes of measured silence")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if *in == "" || *out == "" {
			return usageErr("--in and --out are required")
		}
		if *failover {
			if strings.TrimSpace(*reason) == "" {
				return usageErr("--failover requires --reason: a failover roster records why the Captain was treated as unavailable")
			}
			if *prepare || *partial || *combine {
				return usageErr("--failover is a direct signing step; it does not combine with --prepare, --partial or --combine")
			}
		} else if *reason != "" || *lastSeen != "" || *unverified {
			return usageErr("--reason and --captain-last-seen only apply with --failover")
		}
		if *prepare || *partial || *combine {
			if countNonEmpty(*key, *mate, *offline) > 0 && *combine {
				return usageErr("--combine verifies against the public keys pinned by --data-dir; it reads no private key")
			}
			if *prepare && (*partial || *combine) {
				return usageErr("--prepare writes an unsigned document; it does not sign or combine")
			}
			if *keyPass != "" && (*prepare || *combine) {
				return usageErr("--prepare and --combine read no private key; --key-passphrase-file does not apply")
			}
		}
		if *prev == "" && !*combine {
			if _, err := os.Stat(filepath.Join(*dd, "roster", "current.json")); err == nil {
				*prev = filepath.Join(*dd, "roster", "current.json")
			}
		}
		// SPEC 1: the Mate's copy of the coordinator key is stored
		// passphrase-encrypted and MUST be loaded only by `roster sign
		// --failover`. An encrypted signer file, or a passphrase supplied for
		// one, is that copy; a command that reads a private key and is not the
		// failover sign refuses it here, before any key is read. --prepare and
		// --combine read no key, so they are not affected.
		if !*prepare && !*combine && !*failover {
			enc, err := encryptedSignerFile(signerFiles{captain: *key, mate: *mate, offline: *offline})
			if err != nil {
				return err
			}
			switch {
			case enc != "" && *partial:
				return withCode(ExitRejected, fmt.Errorf("SPEC 1 loads the stand-by copy of the coordinator key only by `a2a roster sign --failover`, and --failover is a direct signing step that does not combine with --partial: %s is passphrase-encrypted, so it is not read here. Sign the failover directly, or name a plaintext key for the ceremony", enc))
			case enc != "":
				return withCode(ExitRejected, fmt.Errorf("SPEC 1 loads the stand-by copy of the coordinator key only by `a2a roster sign --failover`: %s is passphrase-encrypted, and this sign is not the failover (pass --failover with --reason, or name a plaintext key)", enc))
			case *keyPass != "":
				return withCode(ExitRejected, fmt.Errorf("SPEC 1 loads the stand-by copy of the coordinator key only by `a2a roster sign --failover`: --key-passphrase-file %s was given, and this sign is not the failover (pass --failover with --reason for the stand-by copy, or drop the passphrase to sign with a plaintext key)", *keyPass))
			}
		}
		switch {
		case *prepare:
			return rosterPrepare(*in, *out, *prev, stdout)
		case *partial:
			if countNonEmpty(*key, *mate, *offline) != 1 {
				return usageErr("--partial signs with exactly one key: name one of --key, --mate-key, --offline-key")
			}
			var pass []byte
			if *keyPass != "" {
				var perr error
				if pass, perr = readPassphraseFile(*keyPass); perr != nil {
					return perr
				}
			}
			return rosterSignPartial(signerFiles{captain: *key, mate: *mate, offline: *offline}, *in, *out, *prev, pass, stdout)
		case *combine:
			sigs := splitList(*sigList)
			if len(sigs) < 2 {
				return usageErr("--combine needs at least two --sig files (comma-separated)")
			}
			return rosterCombine(*dd, *in, *out, sigs, stdout)
		}
		if countNonEmpty(*key, *mate, *offline) == 0 {
			return usageErr("name at least one key: --key (captain), --mate-key, --offline-key")
		}
		var keyPassphrase []byte
		if *keyPass != "" {
			var perr error
			if keyPassphrase, perr = readPassphraseFile(*keyPass); perr != nil {
				return perr
			}
		}
		return rosterSign(*dd, signerFiles{captain: *key, mate: *mate, offline: *offline}, *in, *out, *prev, *downgrade,
			keyPassphrase, failoverRequest{enabled: *failover, reason: *reason, lastSeen: *lastSeen}, stdout, stderr)
	case "install":
		bootstrapSeq := fs.Uint64("bootstrap-seq", 0, "the sequence this node bootstraps from when it holds no roster and is joining an existing chain (default 1, the genesis)")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return usageErr("usage: a2a roster install [--bootstrap-seq N] <file>")
		}
		return rosterInstall(*dd, pos[0], *bootstrapSeq, stdout)
	case "rebaseline":
		key := fs.String("key", "", "Captain (coordinator) private key file")
		mate := fs.String("mate-key", "", "Mate private key file")
		offline := fs.String("offline-key", "", "offline recovery private key file")
		why := fs.String("why", "", "why the old chain stopped verifying (required; recorded)")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if strings.TrimSpace(*why) == "" {
			return usageErr("--why is required: a re-baseline records why the old chain stopped verifying")
		}
		signers, err := loadSigners(signerFiles{captain: *key, mate: *mate, offline: *offline}, nil)
		if err != nil {
			return err
		}
		cfg, err := config.Load(*dd)
		if err != nil {
			return err
		}
		kr, err := cfg.Keyring()
		if err != nil {
			return err
		}
		// A re-baseline changes the current roster directly. A running daemon
		// holds its own copy in memory and will not see it, so the two would
		// disagree until a restart; refuse rather than split the node's view.
		if err := os.MkdirAll(filepath.Join(*dd, "run"), 0o700); err != nil {
			return err
		}
		lk, err := config.AcquireLock(filepath.Join(*dd, "run", "daemon.lock"))
		if err != nil {
			return withCode(ExitError, fmt.Errorf("a2a daemon is running in this data directory: stop it before re-baselining, because the re-baseline changes the current roster directly and a running daemon would keep the old one"))
		}
		defer lk.Release()
		rs, err := roster.OpenStore(*dd, kr)
		if err != nil {
			return err
		}
		// The roster being superseded is read before the re-baseline: the
		// baseline clears a failover note (the note records one signing event,
		// and this is another), and that is worth one line, with the same SPEC 2
		// reminder `roster sign` gives.
		before, _ := rs.Current()
		bl, err := rs.Rebaseline(signers, *why)
		if err != nil && !errors.Is(err, roster.ErrNotDurable) {
			return withCode(ExitRejected, err)
		}
		if before != nil && before.Failover != nil {
			warnFailoverCleared(stderr, before.Failover, "this re-baseline")
		}
		cur, _ := rs.Current()
		epoch := uint64(0)
		if cur != nil {
			epoch = cur.Epoch
		}
		fmt.Fprintf(stdout, "re-baselined: seq %d epoch %d signers=%s failed_seq=%d prev_chain=%s stored=%s\n",
			bl.Seq, epoch, strings.Join(bl.Signers, ","), bl.FailedSeq, bl.ExpectedParent, bl.StoredHash)
		fmt.Fprintf(stdout, "reason recorded: %s\n", bl.Why)
		if errors.Is(err, roster.ErrNotDurable) {
			fmt.Fprintf(stderr, "WARN: the baseline roster is in effect but its durability could not be confirmed: %v\n", err)
		}
		return nil
	case "show":
		if _, err := parse(fs, args); err != nil {
			return err
		}
		var doc opview.RosterDocument
		found, why, err := daemonFirst(*dd, &doc, "/local/v1/roster", 0)
		if err != nil {
			return err
		}
		if !found {
			if doc, err = opview.Roster(*dd); err != nil {
				return directReadFailure(*dd, why, err)
			}
			directReadNote(stderr, *dd, why)
		}
		if *js {
			return printJSON(stdout, doc)
		}
		// What is printed is what was verified: the document below is the
		// exact signed bytes, and the line above says which sequence and
		// signers they came out as. A document that does not verify is not
		// shown as "the roster" at all (batch twenty-two, item 15).
		if !doc.Verified {
			return withCode(ExitRejected, fmt.Errorf("the installed roster at %s does not verify against this node's pinned keys: %s",
				doc.Path, doc.VerifyError))
		}
		fmt.Fprintf(stderr, "verified: seq %d epoch %d signers=%s hash=%s\n", doc.Seq, doc.Epoch, strings.Join(doc.Signers, ","), doc.Hash)
		_, err = stdout.Write(doc.Document)
		return err
	case "human":
		return rosterHuman(args, stdout, stderr)
	case "agent":
		return rosterAgent(args, stdout, stderr)
	case "agents":
		// The flat principal list a guard reads. It comes from the installed,
		// verified roster, not from a draft: an unsigned list is not an answer
		// to "is this sender a person?".
		if _, err := parse(fs, args); err != nil {
			return err
		}
		return rosterAgents(*dd, *js, stdout)
	case "verify":
		ck := fs.String("coordinator-key", "", "captain public key ed25519:<hex> (default: pinned key of --data-dir)")
		mk := fs.String("mate-key", "", "mate public key ed25519:<hex> (default: pinned key of --data-dir)")
		rk := fs.String("recovery-key", "", "offline recovery public key ed25519:<hex> (default: pinned key of --data-dir)")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return usageErr("usage: a2a roster verify <file>")
		}
		// The pins come from --data-dir unless the flags name them; the
		// successors belong to the same node config and are read with it, so a
		// file a rotation produced verifies where the node that retired the old
		// key would accept it (batch fourteen, item 4).
		c := &config.Config{CoordinatorKey: *ck, MateKey: *mk, RecoveryKey: *rk}
		if *ck == "" || *mk == "" || *rk == "" {
			cfg, err := config.Load(*dd)
			if err != nil {
				return err
			}
			if *ck == "" {
				c.CoordinatorKey = cfg.CoordinatorKey
			}
			if *mk == "" {
				c.MateKey = cfg.MateKey
			}
			if *rk == "" {
				c.RecoveryKey = cfg.RecoveryKey
			}
			c.CoordinatorKeyNext = cfg.CoordinatorKeyNext
			c.MateKeyNext = cfg.MateKeyNext
			c.RecoveryKeyNext = cfg.RecoveryKeyNext
			c.KeyRotationStart = cfg.KeyRotationStart
		}
		kr, err := c.Keyring()
		if err != nil {
			return err
		}
		// A key this node retired still verifies history and signs nothing that
		// becomes current; the offline check must give the installing node's
		// answer, so its retirement records are read too (batch fourteen,
		// item 4).
		if kr, err = roster.AddRetiredPins(*dd, kr); err != nil {
			return err
		}
		raw, err := os.ReadFile(pos[0])
		if err != nil {
			return err
		}
		r, err := roster.Verify(raw, kr)
		if err != nil {
			return withCode(ExitRejected, err)
		}
		h, _ := roster.Hash(raw)
		fmt.Fprintf(stdout, "OK seq=%d roster_v=%d epoch=%d signers=%s nodes=%d hash=%s\n",
			r.Seq, r.RosterV, r.Epoch, strings.Join(r.Signers, ","), len(r.Nodes), h)
		if r.RosterV < roster.RosterV2 {
			fmt.Fprintf(stdout, "DEPRECATED: this is a v1 roster (one signature); it is accepted only while the fleet moves to v2\n")
		}
		return nil
	}
	return usageErr("unknown roster subcommand %q", sub)
}

// signerFiles are the three private key files a v2 roster may be signed with;
// at least two must be given. The recovery key lives on no node: its file is
// named on the command line only when the operator is using it.
type signerFiles struct{ captain, mate, offline string }

func countNonEmpty(s ...string) int {
	n := 0
	for _, x := range s {
		if x != "" {
			n++
		}
	}
	return n
}

// loadSigners reads whichever of the three private key files were named. It
// does not decide whether the set is acceptable: the signing rule (two keys of
// the three-key set) is applied by roster.Sign/checkSignerSet, so a one-key
// rebaseline is refused as a signature problem, in that rule's words.
func loadSigners(f signerFiles, passphrase []byte) ([]roster.Signer, error) {
	var signers []roster.Signer
	for _, k := range []struct{ id, path string }{
		{roster.KeyCaptain, f.captain},
		{roster.KeyMate, f.mate},
		{roster.KeyRecovery, f.offline},
	} {
		if k.path == "" {
			continue
		}
		sk, err := identity.LoadEd25519WithPassphrase(k.path, passphrase)
		if err != nil {
			return nil, fmt.Errorf("%s signing key: %w", k.id, err)
		}
		signers = append(signers, roster.Signer{KeyID: k.id, Key: sk})
	}
	return signers, nil
}

// warnFailoverCleared prints the one line a non-failover signing step owes an
// operator whose predecessor carried a failover note: what is being dropped, and
// the SPEC 2 rule the returning active host has to follow. It is one line and
// never a refusal: signing a routine roster over a failover one is the correct
// way back, once the active host holds that roster.
func warnFailoverCleared(stderr io.Writer, fo *roster.Failover, what string) {
	fmt.Fprintf(stderr, "WARN: the roster being superseded carries a failover note (signed_on %s, captain_last_seen %s); %s is not a failover and clears it. The active host installs the stand-by's latest roster before it signs again (SPEC 2)\n",
		fo.SignedOn, fo.CaptainLastSeen, what)
}

// encryptedSignerFile names the first signer file that is in the
// passphrase-encrypted format, or "" when every named file is plaintext. It
// reads no key: SPEC 1 decides whether the stand-by copy of the coordinator key
// may be loaded at all, and that decision is made before anything is decrypted.
func encryptedSignerFile(f signerFiles) (string, error) {
	for _, k := range []struct{ id, path string }{
		{roster.KeyCaptain, f.captain},
		{roster.KeyMate, f.mate},
		{roster.KeyRecovery, f.offline},
	} {
		if k.path == "" {
			continue
		}
		enc, err := identity.EncryptedKeyFile(k.path)
		if err != nil {
			return "", fmt.Errorf("%s signing key: %w", k.id, err)
		}
		if enc {
			return k.path, nil
		}
	}
	return "", nil
}

// failoverRequest is what the --failover flags of `roster sign` asked for.
type failoverRequest struct {
	enabled  bool
	reason   string
	lastSeen string
}

// readPassphraseFile reads a passphrase from a file. One trailing newline (LF
// or CRLF) is removed because that is what an editor or echo leaves behind; the
// rest is the passphrase byte for byte, and an empty one is refused rather than
// used as if the file were absent.
func readPassphraseFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("passphrase file: %w", err)
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	b = bytes.TrimSuffix(b, []byte("\r"))
	if len(b) == 0 {
		return nil, errors.New("the passphrase file is empty")
	}
	return b, nil
}

// captainRole is the roster role that names the active host. The A2A roster has
// no separate captain field (SPEC 2 keeps the role in the cluster roster), and
// the role string is what a signed roster can carry; the same convention names
// the Keeper for delegation.
const captainRole = "captain"

// captainIn finds the node the roster designates as the active host. No
// designation, or two, is refused rather than guessed: the whole point of the
// --failover gate is that this node can prove which host it is replacing.
func captainIn(r *roster.Roster) (*roster.Node, error) {
	var found *roster.Node
	for i := range r.Nodes {
		if !strings.EqualFold(strings.TrimSpace(r.Nodes[i].Role), captainRole) {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("nodes %q and %q both carry role %q; the active host is ambiguous", found.ID, r.Nodes[i].ID, captainRole)
		}
		found = &r.Nodes[i]
	}
	if found == nil {
		return nil, fmt.Errorf("the roster marks no node with role %q, so this node cannot establish that the active host is unavailable", captainRole)
	}
	return found, nil
}

// livePeerRows reads one daemon view for both signing checks.
func livePeerRows(dataDir string) ([]localapi.PathInfo, error) {
	c, err := client(dataDir)
	if err != nil {
		return nil, err
	}
	var rows []localapi.PathInfo
	if err := c.Do("GET", "/local/v1/peers", nil, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func rowFor(rows []localapi.PathInfo, id string) (localapi.PathInfo, bool) {
	for _, row := range rows {
		if row.Peer == id {
			return row, true
		}
	}
	return localapi.PathInfo{}, false
}

// failoverWitness applies SPEC 2 to local evidence only. A SILENT verdict
// alone can mean just over ten minutes, or that the peer was never heard from.
func failoverWitness(row *localapi.PathInfo, storedRx string, now time.Time) (time.Time, error) {
	if row == nil {
		return time.Time{}, errors.New("failover requires a live daemon verdict")
	}
	if row.Verdict != string(probe.Silent) {
		return time.Time{}, fmt.Errorf("verdict is %s (mode %s, %s), failover requires SILENT", verdictName(row.Verdict), row.Mode, row.Reason)
	}
	// A newly started daemon restores LastRx from retained mail. Only a
	// contact or successful dial establishes that it measured the silence.
	if row.LastContact == "" && row.LastDialOK == "" {
		return time.Time{}, errors.New("no live contact or successful dial to establish silence")
	}
	signals := []string{row.LastContact, row.LastDialOK, row.LastRx, storedRx}
	var newest time.Time
	for _, signal := range signals {
		if signal == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, signal)
		if err != nil {
			return time.Time{}, fmt.Errorf("invalid local contact time %q", signal)
		}
		if t.After(newest) {
			newest = t
		}
	}
	if newest.IsZero() {
		return time.Time{}, errors.New("no local contact time to establish silence")
	}
	if now.Sub(newest) < 30*time.Minute {
		return time.Time{}, fmt.Errorf("failover requires at least 30 minutes of silence since the last local contact (%s)", newest.UTC().Format(time.RFC3339))
	}
	return newest, nil
}

// failoverNote authorizes failover before applying any operator annotations.
func failoverNote(dataDir string, prevRaw []byte, req failoverRequest, rows []localapi.PathInfo, peerErr error) (*roster.Failover, error) {
	self, err := config.Load(dataDir)
	if err != nil {
		return nil, err
	}
	if prevRaw == nil {
		return nil, withCode(ExitRejected, errors.New("--failover needs the roster being superseded: without it this node cannot name the host it is replacing"))
	}
	prev, err := roster.Parse(prevRaw)
	if err != nil {
		return nil, err
	}
	active, err := captainIn(prev)
	if err != nil {
		return nil, withCode(ExitRejected, err)
	}
	if active.ID == self.NodeID {
		return nil, withCode(ExitRejected, fmt.Errorf("this node (%s) is the active host; a failover roster is signed by the Mate, not by the host it replaces", self.NodeID))
	}
	if peerErr != nil {
		return nil, withCode(ExitRejected, fmt.Errorf("failover requires a live SILENT verdict for %q: %w", active.ID, peerErr))
	}
	live, ok := rowFor(rows, active.ID)
	if !ok {
		return nil, withCode(ExitRejected, fmt.Errorf("the running daemon reports no pair-mode row for the active host %q; refusing to sign failover on an unread view", active.ID))
	}

	// Retained mail can be newer than the daemon's last probe or dial.
	fileRows, err := peerview.FromFiles(dataDir)
	if err != nil {
		return nil, withCode(ExitRejected, fmt.Errorf("cannot read stored contact for %q: %w", active.ID, err))
	}
	stored, _ := rowFor(fileRows, active.ID)
	witness, err := failoverWitness(&live, stored.LastRx, time.Now())
	if err != nil {
		return nil, withCode(ExitRejected, fmt.Errorf("refusing failover for active host %q: %w", active.ID, err))
	}

	seen := strings.TrimSpace(req.lastSeen)
	if seen == "" {
		seen = witness.UTC().Format(time.RFC3339)
	} else {
		t, err := time.Parse(time.RFC3339, seen)
		if err != nil {
			return nil, usageErr("--captain-last-seen must be RFC3339, got %q", seen)
		}
		seen = t.UTC().Format(time.RFC3339)
	}
	reason := strings.TrimSpace(req.reason)
	return &roster.Failover{SignedOn: self.NodeID, CaptainLastSeen: seen, Reason: reason}, nil
}

// verdictName is a verdict for a message: an empty one is named rather than
// left as empty quotes, because "measured nothing" is the point.
func verdictName(v string) string {
	if strings.TrimSpace(v) == "" {
		return "unmeasured (the row carries no verdict)"
	}
	return v
}

// rosterSign signs a roster with the keys it was given. It signs what the
// document says it is: a document that declares roster_v 2 is a v2 roster, and
// a single key is refused rather than quietly written as a v1 one (batch
// fourteen, item 2) - a silent downgrade produces a document that looks like a
// legitimate v1 roster, which is how the fork in the live run was made. The
// downgrade path is explicit, names the version, and is refused unless the node
// this data directory belongs to holds no roster: a node that holds a roster
// refuses a v1 document outright, so writing one there is a file nothing will
// install.
func rosterSign(dataDir string, files signerFiles, in, out, prevFile, downgrade string, keyPassphrase []byte, fo failoverRequest, stdout, stderr io.Writer) error {
	signers, err := loadSigners(files, keyPassphrase)
	if err != nil {
		return err
	}
	var r roster.Roster
	if err := fsutil.ReadJSON(in, &r); err != nil {
		return err
	}
	// The version the document declares is read before anything is signed. The
	// tool may not decide that a v2 document is a v1 one because only one key
	// was named; that decision belongs to the operator, spelled as a flag.
	declared := r.RosterV
	// --failover writes the v2 failover field. A single key writes the v1
	// envelope, which cannot carry it, and a note written there is invisible
	// exactly where it matters: every node that holds a v2 roster refuses a
	// document declaring an older version. Refuse the shape that would produce
	// one, naming the version the document declares, rather than emit a
	// failover roster nothing reads.
	if fo.enabled {
		if downgrade != "" {
			return usageErr("--failover writes the v2 failover field; --downgrade-to v1 writes the one-signature envelope, which cannot carry it")
		}
		if len(signers) == 1 {
			return withCode(ExitRejected, fmt.Errorf("--failover writes the failover note into a v2 roster, and one key writes the v1 envelope (the document declares roster_v %d): a v1 document cannot carry the note, and every node that holds a v2 roster refuses one, so this failover would be written where nothing reads it. Name two keys of the three-key set", declared))
		}
	}
	switch {
	case downgrade != "":
		if downgrade != "1" && downgrade != "v1" {
			return usageErr("--downgrade-to takes v1: it is the only older envelope this tool writes")
		}
		if len(signers) != 1 || signers[0].KeyID != roster.KeyCaptain {
			return usageErr("--downgrade-to v1 writes the one-signature envelope; name exactly the captain key with --key")
		}
		if declared < roster.RosterV2 {
			return usageErr("the document already declares roster_v %d; there is nothing to downgrade", declared)
		}
		if _, err := os.Stat(filepath.Join(dataDir, "roster", "current.json")); err == nil {
			return withCode(ExitRejected, fmt.Errorf("this node holds a roster, and a node that holds one refuses a v1 roster outright: the downgrade is refused here. Going back to a single signature is a fleet decision, not a signing step"))
		}
		fmt.Fprintln(stderr, "WARN: --downgrade-to v1: writing the older one-signature envelope on purpose; every node that holds a v2 roster will refuse it")
	case len(signers) == 1 && declared >= roster.RosterV2:
		return withCode(ExitRejected, fmt.Errorf("the document declares roster_v %d, so it is a v2 roster: a v2 roster needs two signatures from the three-key set, and only %q was offered. Name a second key (--mate-key or --offline-key), or pass --downgrade-to v1 to write the older one-signature envelope deliberately", declared, signers[0].KeyID))
	case len(signers) == 1 && signers[0].KeyID != roster.KeyCaptain:
		return usageErr("a v1 roster is signed by the captain key (--key) only; a roster signed by %q alone is not a roster any verifier reads", signers[0].KeyID)
	}
	var prevRaw []byte
	if prevFile != "" {
		if prevRaw, err = os.ReadFile(prevFile); err != nil {
			return err
		}
	}
	// The failover note is built here, before anything is signed: it needs the
	// roster being superseded to know who the Captain is, and the local peer
	// view to know whether this node can still see it. A normal sign passes nil
	// and setVersion clears any note the input document carried.
	var peers []localapi.PathInfo
	var peerErr error
	if prevRaw != nil {
		peers, peerErr = livePeerRows(dataDir)
	}
	var failover *roster.Failover
	if fo.enabled {
		if failover, err = failoverNote(dataDir, prevRaw, fo, peers, peerErr); err != nil {
			return err
		}
	}
	// Refuse if any reachable node holds a higher seq (SPEC 2). The check needs
	// the running daemon's measured view of its peers; when it does not answer,
	// the check does not run, and a check that did not run is said out loud
	// rather than passed off as one that found nothing. It stays a warning:
	// making a stopped daemon a signing outage is a decision for later.
	if prevRaw != nil {
		if peerErr != nil {
			fmt.Fprintln(stderr, "WARN: the peer-seq check was skipped: no running daemon answered /local/v1/peers, so this node cannot see whether a peer already holds a higher seq")
		} else if p, perr := roster.Parse(prevRaw); perr == nil {
			for _, pi := range peers {
				if pi.PeerRosterSeq > p.Seq {
					return withCode(ExitRejected, fmt.Errorf("peer %s holds roster seq %d > %d; install it first", pi.Peer, pi.PeerRosterSeq, p.Seq))
				}
			}
		}
	}
	// One key is the v1 envelope an existing deployment still signs; two or
	// more is v2. The epoch follows from the key set: unchanged for the
	// routine pair, one more when the offline recovery key signs, and the
	// recovery flag says which of the two this roster is.
	var prevRoster *roster.Roster
	if prevRaw != nil {
		if prevRoster, err = roster.Parse(prevRaw); err != nil {
			return err
		}
	}
	// A note records one signing event, so a normal sign clears it (it already
	// did: the note is only passed to setVersion by a failover sign). Say so,
	// and say what SPEC 2 asks of the active host on its return: it installs
	// the stand-by's latest roster before it signs again. The operator is
	// signed in, not refused.
	if prevRoster != nil && prevRoster.Failover != nil && !fo.enabled {
		warnFailoverCleared(stderr, prevRoster.Failover, "this sign")
	}
	var raw []byte
	if len(signers) == 1 {
		raw, err = roster.SignV1(&r, signers[0].Key, prevRaw, failover)
		if err == nil {
			fmt.Fprintln(stderr, "DEPRECATED: signing a v1 roster (one coordinator signature); every node refuses one once it holds a v2 roster, so sign with two of the three keys")
		}
	} else {
		r.Epoch = roster.NextEpoch(prevRoster, signers)
		r.Recovery = roster.HasRecovery(signers)
		raw, err = roster.Sign(&r, signers, prevRaw, failover)
	}
	if err != nil {
		return err
	}
	if _, err := fsutil.WriteFileAtomic(out, raw, 0o644); err != nil {
		return err
	}
	ids := make([]string, 0, len(signers))
	for _, s := range signers {
		ids = append(ids, s.KeyID)
	}
	fmt.Fprintf(stdout, "signed seq=%d epoch=%d recovery=%v signers=%s prev=%s -> %s\n",
		r.Seq, r.Epoch, r.Recovery, strings.Join(ids, ","), r.Prev, out)
	return nil
}

// rosterPrepare writes the document every signer of the two-party ceremony will
// sign: seq, prev and issued_at are filled once, here, so the bytes cannot
// differ between the machines that hold the keys.
func rosterPrepare(in, out, prevFile string, stdout io.Writer) error {
	var r roster.Roster
	if err := fsutil.ReadJSON(in, &r); err != nil {
		return err
	}
	var prevRaw []byte
	if prevFile != "" {
		b, err := os.ReadFile(prevFile)
		if err != nil {
			return err
		}
		prevRaw = b
	}
	raw, err := roster.Prepare(&r, prevRaw)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if _, err := fsutil.WriteFileAtomic(out, raw, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "prepared seq=%d prev=%s -> %s (unsigned: every signer signs this same file)\n", r.Seq, r.Prev, out)
	return nil
}

// rosterSignPartial signs one key's share of a prepared document and writes a
// signature file. A private key never leaves the machine it lives on.
func rosterSignPartial(files signerFiles, in, out, prevFile string, keyPassphrase []byte, stdout io.Writer) error {
	signers, err := loadSigners(files, keyPassphrase)
	if err != nil {
		return err
	}
	if len(signers) != 1 {
		return usageErr("--partial signs with exactly one key")
	}
	raw, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	if prevFile != "" {
		prevRaw, err := os.ReadFile(prevFile)
		if err != nil {
			return err
		}
		r, err := roster.Parse(raw)
		if err != nil {
			return err
		}
		p, err := roster.Parse(prevRaw)
		if err != nil {
			return err
		}
		h, err := roster.Hash(prevRaw)
		if err != nil {
			return err
		}
		if r.Seq != p.Seq+1 || r.Prev != h {
			return withCode(ExitRejected, fmt.Errorf("the document is seq %d with prev %q and does not continue %s (seq %d, %s): sign the prepared successor, not another version", r.Seq, r.Prev, prevFile, p.Seq, h))
		}
	}
	part, err := roster.SignPartial(raw, signers[0])
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if _, err := fsutil.WriteFileAtomic(out, part, 0o644); err != nil {
		return err
	}
	var ps roster.PartialSignature
	if err := fsutil.ReadJSON(out, &ps); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed %s as %s -> %s (a partial signature, not a roster)\n", ps.DocHash, ps.KeyID, out)
	return nil
}

// rosterCombine assembles partial signatures into a roster. Every signature is
// verified against the pinned public key of its id before the file is written,
// so a wrong key, a different document or a duplicate signer fails here, not on
// every node the roster reaches.
func rosterCombine(dataDir, in, out string, sigPaths []string, stdout io.Writer) error {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return err
	}
	kr, err := cfg.Keyring()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	var parts [][]byte
	for _, p := range sigPaths {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		parts = append(parts, b)
	}
	rosterRaw, err := roster.CombineSignatures(raw, parts, kr)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if _, err := fsutil.WriteFileAtomic(out, rosterRaw, 0o644); err != nil {
		return err
	}
	r, err := roster.Parse(rosterRaw)
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(r.Sigs))
	for _, s := range r.Sigs {
		ids = append(ids, s.KeyID)
	}
	h, _ := roster.Hash(rosterRaw)
	fmt.Fprintf(stdout, "combined seq=%d epoch=%d signers=%s hash=%s -> %s\n", r.Seq, r.Epoch, strings.Join(ids, ","), h, out)
	return nil
}

// splitList splits a comma-separated flag value, dropping empty items.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func rosterInstall(dataDir, file string, bootstrapSeq uint64, stdout io.Writer) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	cfg, err := config.Load(dataDir)
	if err != nil {
		return err
	}
	kr, err := cfg.Keyring()
	if err != nil {
		return err
	}
	if _, err := roster.Verify(raw, kr); err != nil {
		return withCode(ExitRejected, err)
	}
	// If the daemon runs, carry the file to it; it applies the same rules.
	if lk, err := config.AcquireLock(filepath.Join(dataDir, "run", "daemon.lock")); err != nil {
		if bootstrapSeq != 0 {
			return withCode(ExitRejected, fmt.Errorf("a daemon is running in this data directory, and the sequence a node bootstraps from is named to the store, not carried to a running daemon: stop the daemon, install with --bootstrap-seq %d, and start it again", bootstrapSeq))
		}
		dst := filepath.Join(dataDir, "roster", "incoming", filepath.Base(file))
		if _, err := fsutil.WriteFileAtomic(dst, raw, 0o644); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "daemon running: carried to", dst)
		return nil
	} else {
		defer lk.Release()
	}
	rs, err := roster.OpenStore(dataDir, kr)
	if err != nil {
		return err
	}
	if bootstrapSeq != 0 {
		if err := rs.SetBootstrapSeq(bootstrapSeq); err != nil {
			return withCode(ExitRejected, err)
		}
	}
	ok, err := rs.Install(raw, nil)
	if ok && errors.Is(err, roster.ErrNotDurable) {
		// Installed, and what the daemon will load; only durability is in doubt.
		fmt.Fprintln(stdout, "installed roster seq", rs.Seq(), "but its durability could not be confirmed (a crash now may bring back the previous roster):", err)
		rosterProfileViolationCheck(dataDir, cfg, rs, stdout)
		return nil
	}
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if !ok {
		fmt.Fprintln(stdout, "already installed: seq", rs.Seq())
		return nil
	}
	fmt.Fprintln(stdout, "installed roster seq", rs.Seq())
	rosterProfileViolationCheck(dataDir, cfg, rs, stdout)
	return nil
}

func runAudit(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a audit show --stream admin|receiver | verify [--export F --roster R --roster-trust K] | trace <msg_id> | export [--stream admin|receiver --out FILE]")
	}
	sub, args := args[0], args[1:]
	fs, dd, js := newFlags("audit "+sub, stderr)
	if sub == "export" {
		fs.Usage = func() {
			fmt.Fprintln(fs.Output(), "usage: a2a audit export --stream admin|receiver --out FILE [--data-dir DIR]")
			fmt.Fprintln(fs.Output(), "The attestation time is the last exported event time (Unix epoch for an empty stream), not the export creation time.")
			fmt.Fprintln(fs.Output(), "Build fails without writing an artifact when the export would exceed 64 MiB.")
			fs.PrintDefaults()
		}
	}
	stream := fs.String("stream", "", "delegation audit stream: admin or receiver")
	outPath := fs.String("out", "", "export output file")
	exportPath := fs.String("export", "", "delegation audit export file to verify")
	rosterPath := fs.String("roster", "", "roster JSON for export verification")
	trustPath := fs.String("roster-trust", "", "roster trust JSON for export verification")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	switch sub {
	case "show":
		if len(pos) != 0 {
			return usageErr("usage: a2a audit show --stream admin|receiver --json")
		}
		if *stream != delegationauditexport.StreamAdmin && *stream != delegationauditexport.StreamReceiver {
			return usageErr("--stream must be admin or receiver")
		}
		res, err := delegationauditexport.Show(*dd, *stream)
		if err != nil {
			return err
		}
		if *js {
			return printJSON(stdout, res)
		}
		for _, ev := range res.Events {
			fmt.Fprintln(stdout, string(ev))
		}
		return nil
	case "verify":
		if *exportPath != "" {
			if len(pos) != 0 {
				return usageErr("usage: a2a audit verify --export F --roster R --roster-trust K [--json]")
			}
			if *rosterPath == "" || *trustPath == "" {
				return usageErr("--roster and --roster-trust are required with --export")
			}
			rosterDoc, _, err := protectedAuthenticateRoster(*rosterPath, *trustPath)
			if err != nil {
				return withCode(ExitRejected, err)
			}
			f, err := os.Open(*exportPath)
			if err != nil {
				return err
			}
			raw, rerr := io.ReadAll(io.LimitReader(f, delegationauditexport.MaxExportBytes+1))
			cerr := f.Close()
			if rerr != nil {
				return rerr
			}
			if cerr != nil {
				return cerr
			}
			rep, verr := delegationauditexport.Verify(raw, rosterDoc)
			if *js {
				if perr := printJSON(stdout, rep); perr != nil {
					return perr
				}
			} else {
				if rep.OK {
					fmt.Fprintf(stdout, "audit export verify: OK stream=%s node=%s seq=%d link=%s records=%d\n", rep.Stream, rep.Node, rep.Seq, rep.Link, rep.Records)
				} else {
					fmt.Fprintf(stdout, "audit export verify: FAIL stream=%s node=%s seq=%d records=%d problems=%s\n", rep.Stream, rep.Node, rep.Seq, rep.Records, strings.Join(rep.Problems, "; "))
				}
				fmt.Fprintf(stdout, "note: %s\n", delegationauditexport.ChecklistLimitNote)
			}
			if verr != nil {
				return withCode(ExitError, verr)
			}
			return nil
		}
		rep, err := audit.Verify(*dd)
		if err != nil {
			return err
		}
		if *js {
			printJSON(stdout, rep)
		} else {
			for _, r := range rep.Rows {
				status := "OK  "
				if len(r.Problems) > 0 {
					status = "FAIL"
				}
				fmt.Fprintf(stdout, "%s %s peer=%s state=%s attempts=%d receipts=%d/%d stages=%s %s\n", status, r.MsgID, r.Peer,
					r.State, r.Attempts, r.Verified, r.Receipts, strings.Join(r.Stages, ","), strings.Join(r.Problems, "; "))
			}
			for _, p := range rep.RosterProblems {
				fmt.Fprintf(stdout, "ROSTER %s\n", p)
			}
			fmt.Fprintf(stdout, "audit verify (offline): node=%s messages=%d receipts_verified=%d failures=%d\n",
				rep.Node, rep.Messages, rep.ReceiptsVerified, rep.Failures)
		}
		if rep.Failures > 0 {
			return withCode(ExitError, fmt.Errorf("%d message(s) failed verification", rep.Failures))
		}
		return nil
	case "trace":
		if len(pos) != 1 {
			return usageErr("usage: a2a audit trace <msg_id>")
		}
		st, err := store.ReadOnly(*dd)
		if err != nil {
			return err
		}
		res := map[string]any{"msg_id": pos[0]}
		if o, ok := st.GetOut(pos[0]); ok {
			o.Envelope, o.Receipts = nil, nil
			res["sender"] = o
		}
		if in, ok := st.FindIn(pos[0]); ok {
			in.Envelope, in.Plaintext = nil, nil
			res["receiver"] = in
		}
		lines, _ := store.AuditLines(*dd, pos[0])
		res["audit_log"] = lines
		if res["sender"] == nil && res["receiver"] == nil {
			return withCode(ExitError, fmt.Errorf("no record of %s", pos[0]))
		}
		return printJSON(stdout, res)
	case "export":
		if *stream != "" || *outPath != "" {
			if *stream != delegationauditexport.StreamAdmin && *stream != delegationauditexport.StreamReceiver {
				return usageErr("--stream must be admin or receiver")
			}
			if *outPath == "" {
				return usageErr("--out is required with --stream")
			}
			raw, err := delegationauditexport.Build(*dd, *stream)
			if err != nil {
				return err
			}
			if _, err := fsutil.WriteFileAtomic(*outPath, raw, 0o644); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "exported %s stream to %s\n", *stream, *outPath)
			return nil
		}
		st, err := store.ReadOnly(*dd)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		for _, o := range st.ListOut(nil) {
			o.Envelope = nil
			enc.Encode(map[string]any{"side": "sender", "row": o})
		}
		for _, in := range st.ListIn(nil) {
			in.Envelope, in.Plaintext = nil, nil
			enc.Encode(map[string]any{"side": "receiver", "row": in})
		}
		return nil
	}
	return usageErr("unknown audit subcommand %q", sub)
}

// runRelay controls the optional hub mailbox through the authenticated local
// API: status, drain/resume, and retiring an empty mailbox after drain.
func runRelay(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a relay status|drain|resume|retire [--data-dir DIR]")
	}
	sub := args[0]
	switch sub {
	case "status", "drain", "resume", "retire":
	default:
		return usageErr("usage: a2a relay status|drain|resume|retire [--data-dir DIR]")
	}
	fs, dd, _ := newFlags("relay "+sub, stderr)
	if _, err := parse(fs, args[1:]); err != nil {
		return err
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	var out map[string]any
	switch sub {
	case "status":
		err = c.Do(http.MethodGet, "/local/v1/relay", nil, &out)
	case "drain", "resume":
		err = c.Do(http.MethodPost, "/local/v1/relay/drain", map[string]bool{"drain": sub == "drain"}, &out)
	case "retire":
		err = c.Do(http.MethodPost, "/local/v1/relay/retire", map[string]any{}, &out)
	}
	if err != nil {
		return err
	}
	printJSON(stdout, out)
	return nil
}

// runCleanup asks the daemon to run one queue cleanup pass now and prints the
// removed counts. Automatic cleanup still runs in the daemon's own sweeper.
func runCleanup(args []string, stdout, stderr io.Writer) error {
	fs, dd, _ := newFlags("cleanup", stderr)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	var out map[string]any
	if err := c.Do(http.MethodPost, "/local/v1/cleanup", map[string]any{}, &out); err != nil {
		return err
	}
	printJSON(stdout, out)
	return nil
}
