package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"a2a/internal/audit"
	"a2a/internal/config"
	"a2a/internal/daemon"
	"a2a/internal/fsutil"
	"a2a/internal/identity"
	"a2a/internal/localapi"
	"a2a/internal/notimpl"
	"a2a/internal/roster"
	"a2a/internal/store"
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
	return pos, nil
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func client(dataDir string) (*localapi.Client, error) { return localapi.NewClient(dataDir) }

func runInit(args []string, stdout, stderr io.Writer) error {
	fs, dd, _ := newFlags("init", stderr)
	node := fs.String("node", "", "node id (lowercase)")
	listen := fs.String("listen", "", "peer listener bind address host:port (empty: no listener)")
	adv := fs.String("advertise", "", "listen URL to declare in the roster (default https://<listen>; 'none' for no declaration)")
	api := fs.String("api", localapi.DefaultAddr, "local API address (loopback only)")
	coord := fs.String("coordinator-key", "", "coordinator public key to pin, ed25519:<hex>")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if !identity.ValidNodeID(*node) {
		return usageErr("--node must be a short lowercase id")
	}
	if _, err := identity.ParseSignKey(*coord); err != nil {
		return usageErr("--coordinator-key: %v", err)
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
	cfg := &config.Config{NodeID: *node, Listen: *listen, Advertise: advertise, APIAddr: *api, CoordinatorKey: *coord}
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
	if _, err := parse(fs, args); err != nil {
		return err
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
	fs.StringVar(&req.ContentType, "content-type", "", "payload content type")
	fs.StringVar(&req.CorrelationID, "corr", "", "correlation id")
	fs.StringVar(&req.InReplyTo, "reply-to", "", "msg_id this answers")
	fs.StringVar(&req.IdempotencyKey, "idem", "", "idempotency key")
	fs.StringVar(&req.FromAgent, "from-agent", "", "sending agent name")
	fs.BoolVar(&req.RequirePath, "require-path", false, "fail (exit 3) instead of WAITING_PATH")
	fs.StringVar(&req.Attach, "attach", "", "file to send as a blob (kind defaults to file)")
	deadline := fs.Duration("deadline", 24*time.Hour, "deadline, e.g. 60s, 2h")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if req.To == "" {
		return usageErr("--to is required")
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
	c, err := client(*dd)
	if err != nil {
		return err
	}
	if req.Attach != "" {
		c.HTTP.Timeout = 10 * time.Minute // the daemon hashes and stores the file first
	}
	var resp localapi.SendResponse
	if err := c.Do("POST", "/local/v1/send", &req, &resp); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, resp)
	}
	fmt.Fprintln(stdout, resp.MsgID)
	if resp.State != "QUEUED" {
		fmt.Fprintf(stderr, "state %s (mode %s: %s), deadline %s\n", resp.State, resp.Path.Mode, resp.Path.Reason, resp.Deadline)
	}
	return nil
}

func runBlob(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a blob put <file> | a2a blob get <sha256:hash> <dest>")
	}
	sub, args := args[0], args[1:]
	fs, dd, js := newFlags("blob "+sub, stderr)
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
	default:
		return usageErr("usage: a2a blob put <file> | a2a blob get <sha256:hash> <dest>")
	}
	if *js {
		return printJSON(stdout, ref)
	}
	fmt.Fprintln(stdout, ref.Hash, ref.Size, ref.Name)
	return nil
}

func runInbox(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("inbox", stderr)
	agent := fs.String("agent", "", "only messages for this agent (plus node-wide ones)")
	all := fs.Bool("all", false, "include taken, completed and expired messages")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	q := url.Values{}
	if *agent != "" {
		q.Set("agent", *agent)
	}
	if *all {
		q.Set("all", "1")
	}
	var res []localapi.Message
	if err := c.Do("GET", "/local/v1/inbox?"+q.Encode(), nil, &res); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, res)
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
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("usage: a2a ack <msg_id>")
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	var m localapi.Message
	if err := c.Do("POST", "/local/v1/ack", &localapi.AckRequest{MsgID: pos[0]}, &m); err != nil {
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
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("usage: a2a complete <msg_id> --outcome done|failed|rejected [--text ...]")
	}
	c, err := client(*dd)
	if err != nil {
		return err
	}
	var m localapi.Message
	if err := c.Do("POST", "/local/v1/complete", &localapi.CompleteRequest{MsgID: pos[0], Outcome: *outcome, Text: *text}, &m); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, m)
	}
	fmt.Fprintln(stdout, m.MsgID, m.State)
	return nil
}

func runStatus(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("status", stderr)
	corr := fs.String("corr", "", "only this correlation id")
	all := fs.Bool("all", false, "include receipt envelopes")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	c, err := client(*dd)
	if err != nil {
		return err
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

func printPeers(stdout io.Writer, res []localapi.PathInfo) error {
	tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PEER\tMODE\tVERDICT\tEVIDENCE_AGE\tPENDING\tREASON")
	for _, p := range res {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%ds\t%d\t%s\n", p.Peer, p.Mode, p.Verdict, p.EvidenceAgeS, p.OutboxPending, p.Reason)
	}
	return tw.Flush()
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
	return printPeers(stdout, res)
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

func runRoster(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a roster keygen|sign|install|show|verify|derive ...")
	}
	sub, args := args[0], args[1:]
	fs, dd, _ := newFlags("roster "+sub, stderr)
	switch sub {
	case "keygen":
		out := fs.String("out", "", "coordinator key file to create")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if *out == "" {
			return usageErr("--out is required")
		}
		pub, err := identity.GenerateCoordinatorKey(*out)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, pub)
		return nil
	case "sign":
		key := fs.String("key", "", "coordinator private key file")
		in := fs.String("in", "", "unsigned roster JSON ({\"nodes\":[...]})")
		out := fs.String("out", "", "signed roster output")
		prev := fs.String("prev", "", "signed roster being superseded (default: current roster of --data-dir, if any)")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if *key == "" || *in == "" || *out == "" {
			return usageErr("--key, --in and --out are required")
		}
		if *prev == "" {
			if _, err := os.Stat(filepath.Join(*dd, "roster", "current.json")); err == nil {
				*prev = filepath.Join(*dd, "roster", "current.json")
			}
		}
		return rosterSign(*dd, *key, *in, *out, *prev, stdout)
	case "install":
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return usageErr("usage: a2a roster install <file>")
		}
		return rosterInstall(*dd, pos[0], stdout)
	case "show":
		if _, err := parse(fs, args); err != nil {
			return err
		}
		b, err := os.ReadFile(filepath.Join(*dd, "roster", "current.json"))
		if err != nil {
			return err
		}
		_, err = stdout.Write(b)
		return err
	case "verify":
		ck := fs.String("coordinator-key", "", "coordinator public key ed25519:<hex> (default: pinned key of --data-dir)")
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return usageErr("usage: a2a roster verify <file>")
		}
		if *ck == "" {
			cfg, err := config.Load(*dd)
			if err != nil {
				return err
			}
			*ck = cfg.CoordinatorKey
		}
		pub, err := identity.ParseSignKey(*ck)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(pos[0])
		if err != nil {
			return err
		}
		r, err := roster.Verify(raw, pub)
		if err != nil {
			return withCode(ExitRejected, err)
		}
		h, _ := roster.Hash(raw)
		fmt.Fprintf(stdout, "OK seq=%d nodes=%d hash=%s\n", r.Seq, len(r.Nodes), h)
		return nil
	case "derive":
		return fmt.Errorf("%w (cluster roster format is SPEC open item 1)", notimpl.ErrNotImplemented)
	}
	return usageErr("unknown roster subcommand %q", sub)
}

func rosterSign(dataDir, keyFile, in, out, prevFile string, stdout io.Writer) error {
	sk, err := identity.LoadEd25519(keyFile)
	if err != nil {
		return err
	}
	var r roster.Roster
	if err := fsutil.ReadJSON(in, &r); err != nil {
		return err
	}
	var prevRaw []byte
	if prevFile != "" {
		if prevRaw, err = os.ReadFile(prevFile); err != nil {
			return err
		}
	}
	// Refuse if any reachable node holds a higher seq (SPEC 2).
	if c, err := client(dataDir); err == nil && prevRaw != nil {
		var peers []localapi.PathInfo
		if c.Do("GET", "/local/v1/peers", nil, &peers) == nil {
			p, _ := roster.Parse(prevRaw)
			for _, pi := range peers {
				if pi.PeerRosterSeq > p.Seq {
					return withCode(ExitRejected, fmt.Errorf("peer %s holds roster seq %d > %d; install it first", pi.Peer, pi.PeerRosterSeq, p.Seq))
				}
			}
		}
	}
	raw, err := roster.Sign(&r, sk, prevRaw, nil)
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(out, raw, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed seq=%d prev=%s -> %s\n", r.Seq, r.Prev, out)
	return nil
}

func rosterInstall(dataDir, file string, stdout io.Writer) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	cfg, err := config.Load(dataDir)
	if err != nil {
		return err
	}
	pub, err := identity.ParseSignKey(cfg.CoordinatorKey)
	if err != nil {
		return err
	}
	if _, err := roster.Verify(raw, pub); err != nil {
		return withCode(ExitRejected, err)
	}
	// If the daemon runs, carry the file to it; it applies the same rules.
	if lk, err := config.AcquireLock(filepath.Join(dataDir, "run", "daemon.lock")); err != nil {
		dst := filepath.Join(dataDir, "roster", "incoming", filepath.Base(file))
		if err := fsutil.WriteFileAtomic(dst, raw, 0o644); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "daemon running: carried to", dst)
		return nil
	} else {
		defer lk.Release()
	}
	rs, err := roster.OpenStore(dataDir, pub)
	if err != nil {
		return err
	}
	ok, err := rs.Install(raw, nil)
	if ok && errors.Is(err, roster.ErrNotDurable) {
		// Installed, and what the daemon will load; only durability is in doubt.
		fmt.Fprintln(stdout, "installed roster seq", rs.Seq(), "but its durability could not be confirmed (a crash now may bring back the previous roster):", err)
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
	return nil
}

func runAudit(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a audit verify|trace <msg_id>|export")
	}
	sub, args := args[0], args[1:]
	fs, dd, js := newFlags("audit "+sub, stderr)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	switch sub {
	case "verify":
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
