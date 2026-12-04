package daemon

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"a2a/internal/blob"
	"a2a/internal/envelope"
	"a2a/internal/ids"
	"a2a/internal/localapi"
	"a2a/internal/pairmode"
	"a2a/internal/probe"
	"a2a/internal/store"
)

// startLocalAPI serves the local API on loopback only.
func (n *Node) startLocalAPI() (*http.Server, error) {
	host, _, err := net.SplitHostPort(n.cfg.APIAddr)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("local API must bind to loopback, got %q", n.cfg.APIAddr)
	}
	ln, err := net.Listen("tcp", n.cfg.APIAddr)
	if err != nil {
		return nil, fmt.Errorf("local API: %w", err)
	}
	if err := n.writeRunFiles(ln.Addr()); err != nil {
		ln.Close()
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /local/v1/send", n.local(n.apiSend))
	mux.HandleFunc("GET /local/v1/inbox", n.local(n.apiInbox))
	mux.HandleFunc("POST /local/v1/ack", n.local(n.apiAck))
	mux.HandleFunc("POST /local/v1/complete", n.local(n.apiComplete))
	mux.HandleFunc("GET /local/v1/status", n.local(n.apiStatus))
	mux.HandleFunc("GET /local/v1/peers", n.local(n.apiPeers))
	mux.HandleFunc("GET /local/v1/reach/{peer}", n.local(n.apiReach))
	mux.HandleFunc("GET /local/v1/health", n.local(n.apiHealth))
	mux.HandleFunc("GET /local/v1/conns", n.local(func(*http.Request) (any, error) { return n.conns.Snapshot(), nil }))
	mux.HandleFunc("POST /local/v1/blob/put", n.local(n.apiBlobPut))
	mux.HandleFunc("POST /local/v1/blob/get", n.local(n.apiBlobGet))
	mux.HandleFunc("GET /local/v1/blobstats", n.local(func(*http.Request) (any, error) { return n.blobStats(), nil }))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(ln)
	return srv, nil
}

type apiFunc func(r *http.Request) (any, error)

func (n *Node) local(f apiFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(n.apiToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, &localapi.Error{Code: "UNAUTHORIZED", Message: "bad or missing token"})
			return
		}
		v, err := f(r)
		if err != nil {
			var e *localapi.Error
			if !errors.As(err, &e) {
				e = &localapi.Error{Code: localapi.CodeInternal, Message: err.Error()}
			}
			status := http.StatusBadRequest
			switch e.Code {
			case localapi.CodeUnroutable, localapi.CodeNoCurrentPath, localapi.CodeConflict:
				status = http.StatusConflict
			case localapi.CodeNotFound, localapi.CodeUnknownPeer:
				status = http.StatusNotFound
			case localapi.CodeInternal:
				status = http.StatusInternalServerError
			}
			writeJSON(w, status, e)
			return
		}
		writeJSON(w, http.StatusOK, v)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func apiErr(code, format string, a ...any) error {
	return &localapi.Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

func decode(r *http.Request, v any) error {
	if err := json.NewDecoder(io.LimitReader(r.Body, 2*envelope.MaxInlinePayload)).Decode(v); err != nil {
		return apiErr(localapi.CodeBadRequest, "bad JSON: %v", err)
	}
	return nil
}

func (n *Node) apiSend(r *http.Request) (any, error) {
	var req localapi.SendRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	to, toAgent, _ := strings.Cut(req.To, "/")
	kind := envelope.Kind(req.Kind)
	if kind == "" {
		kind = envelope.KindText
	}
	switch {
	case !envelope.ValidKind(kind) || kind == envelope.KindReceipt:
		return nil, apiErr(localapi.CodeBadRequest, "kind %q cannot be sent in slice 1", kind)
	case kind == envelope.KindFile && req.Attach == "":
		return nil, apiErr(localapi.CodeBadRequest, "kind file needs --attach <path>")
	case len(req.Text) > envelope.MaxInlinePayload:
		return nil, apiErr(localapi.CodeTooLarge, "payload %d bytes exceeds the 256 KiB inline limit", len(req.Text))
	}
	if _, ok := n.rosterNode(to); !ok || to == n.cfg.NodeID {
		return nil, apiErr(localapi.CodeUnknownPeer, "%q is not a peer in roster seq %d", to, n.rs.Seq())
	}
	mode := n.Mode(to)
	if mode == pairmode.NoPathDeclared {
		n.st.Audit(map[string]any{"side": "sender", "event": "unroutable", "peer": to, "kind": kind})
		n.log.Warn("send refused: UNROUTABLE", "peer", to)
		return nil, apiErr(localapi.CodeUnroutable, "no direct path between %s and %s: neither accepts inbound connections; "+
			"this layer does not relay (SPEC 4, D1)", n.cfg.NodeID, to)
	}
	if mode == pairmode.NoPathMeasured && req.RequirePath {
		return nil, apiErr(localapi.CodeNoCurrentPath, "no current path to %s (measured); nothing queued", to)
	}
	dls := req.DeadlineS
	if dls == 0 {
		dls = pairmode.DefaultDeadlineS
	}
	if dls < 1 || dls > pairmode.MaxDeadlineS {
		return nil, apiErr(localapi.CodeBadRequest, "deadline must be 1 s to 7 days")
	}
	ct := req.ContentType
	if ct == "" {
		ct = "text/plain; charset=utf-8"
	}
	var refs []envelope.BlobRef
	var hashes []string
	if req.Attach != "" {
		hash, size, err := blob.Put(n.dataDir, req.Attach)
		if err != nil {
			return nil, apiErr(localapi.CodeBadRequest, "attach: %v", err)
		}
		refs = []envelope.BlobRef{{Hash: hash, Size: size, ContentType: "application/octet-stream", Name: filepath.Base(req.Attach)}}
		hashes = []string{hash}
		n.log.Info("blob stored for send", "hash", hash, "size", size, "name", filepath.Base(req.Attach))
	}
	dl := time.Now().Add(time.Duration(dls) * time.Second)
	e, raw, err := n.makeEnvelope(to, kind, []byte(req.Text), ct, envOpts{FromAgent: req.FromAgent, ToAgent: toAgent,
		CorrelationID: req.CorrelationID, InReplyTo: req.InReplyTo, IdempotencyKey: req.IdempotencyKey, Deadline: dl, Refs: refs})
	if err != nil {
		return nil, err
	}
	o := &store.OutRecord{MsgID: e.MsgID, Peer: to, Kind: kind, FromAgent: req.FromAgent, ToAgent: toAgent,
		CorrelationID: req.CorrelationID, IdempotencyKey: req.IdempotencyKey, PayloadHash: e.PayloadHash,
		BlobHashes: hashes, CreatedAt: e.CreatedAt, Deadline: dl, Envelope: raw}
	o.SetState(n.initialState(to), "send ("+string(mode)+")")
	if err := n.st.PutOut(o); err != nil {
		return nil, apiErr(localapi.CodeDiskLow, "outbox commit failed: %v", err)
	}
	n.log.Info("message queued", "msg_id", e.MsgID, "peer", to, "kind", string(kind), "state", string(o.State), "mode", string(mode))
	n.wakePeer(to)
	return &localapi.SendResponse{MsgID: e.MsgID, State: string(o.State), Deadline: e.Deadline, Path: n.pathInfo(to)}, nil
}

func inboxItem(r *store.InRecord) localapi.Message {
	m := localapi.Message{MsgID: r.MsgID, From: r.From, FromAgent: r.FromAgent, ToAgent: r.ToAgent, Kind: string(r.Kind),
		ContentType: r.ContentType, Text: string(r.Plaintext), State: string(r.State), CorrelationID: r.CorrelationID,
		InReplyTo: r.InReplyTo, CreatedAt: r.CreatedAt, Deadline: ids.Format(r.Deadline), DuplicateOf: r.DuplicateOf,
		AttemptsSeen: r.AttemptsSeen, BlobError: r.BlobError, BlobVerified: r.BlobVerifiedAt}
	for _, b := range r.BlobRefs {
		m.Blobs = append(m.Blobs, localapi.BlobRef{Hash: b.Hash, Size: b.Size, ContentType: b.ContentType, Name: b.Name})
	}
	return m
}

func (n *Node) apiBlobPut(r *http.Request) (any, error) {
	var req localapi.BlobPutRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	hash, size, err := blob.Put(n.dataDir, req.Path)
	if err != nil {
		return nil, apiErr(localapi.CodeBadRequest, "%v", err)
	}
	return localapi.BlobRef{Hash: hash, Size: size, Name: filepath.Base(req.Path)}, nil
}

// apiBlobGet copies a verified blob out; only blobs that passed SHA-256
// verification are ever in the store.
func (n *Node) apiBlobGet(r *http.Request) (any, error) {
	var req localapi.BlobGetRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if !blob.ValidHash(req.Hash) || req.Dest == "" {
		return nil, apiErr(localapi.CodeBadRequest, "need hash sha256:<hex> and dest")
	}
	if !blob.Has(n.dataDir, req.Hash) {
		return nil, apiErr(localapi.CodeNotFound, "no verified blob %s", req.Hash)
	}
	size, err := blob.CopyOut(n.dataDir, req.Hash, req.Dest)
	if err != nil {
		return nil, err
	}
	return localapi.BlobRef{Hash: req.Hash, Size: size, Name: req.Dest}, nil
}

func (n *Node) apiInbox(r *http.Request) (any, error) {
	agent, all := r.URL.Query().Get("agent"), r.URL.Query().Get("all") != ""
	now := time.Now()
	res := []localapi.Message{}
	for _, m := range n.st.ListIn(func(m *store.InRecord) bool {
		if m.Kind == envelope.KindReceipt || m.Rejected {
			return false
		}
		if agent != "" && m.ToAgent != "" && m.ToAgent != agent {
			return false
		}
		return all || m.State == envelope.RxAvailable && now.Before(m.Deadline)
	}) {
		item := inboxItem(m)
		if len(m.BlobRefs) > 0 && (m.State == envelope.RxAccepted || m.State == envelope.RxBlobWaiting) {
			item.BlobWait, item.BlobWaitAgeS = n.InboundWait(m, now)
		}
		res = append(res, item)
	}
	return res, nil
}

func (n *Node) findInbox(id string) (*store.InRecord, error) {
	m, ok := n.st.FindIn(id)
	if !ok || m.Kind == envelope.KindReceipt || m.Rejected {
		return nil, apiErr(localapi.CodeNotFound, "no inbox message %s", id)
	}
	return m, nil
}

func (n *Node) apiAck(r *http.Request) (any, error) {
	var req localapi.AckRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	m, err := n.findInbox(req.MsgID)
	if err != nil {
		return nil, err
	}
	if err := n.take(m); err != nil {
		return nil, err
	}
	m, _ = n.st.FindIn(req.MsgID)
	return inboxItem(m), nil
}

// take moves AVAILABLE -> TAKEN and queues the processed receipt.
func (n *Node) take(m *store.InRecord) error {
	if m.State == envelope.RxTaken {
		return nil
	}
	if m.State != envelope.RxAvailable {
		return apiErr(localapi.CodeConflict, "message %s is %s, not AVAILABLE", m.MsgID, m.State)
	}
	if time.Now().After(m.Deadline) {
		return apiErr(localapi.CodeConflict, "message %s is past its deadline", m.MsgID)
	}
	err := n.st.UpdateIn(m.From, m.MsgID, func(r *store.InRecord) error {
		if r.State != envelope.RxAvailable {
			return apiErr(localapi.CodeConflict, "message %s is %s", r.MsgID, r.State)
		}
		r.TakenAt = ids.Now()
		r.SetState(envelope.RxTaken, "ack")
		return nil
	})
	if err != nil {
		return err
	}
	n.enqueueReceipt(m.From, m.MsgID, envelope.StageProcessed, "", "")
	return nil
}

func (n *Node) apiComplete(r *http.Request) (any, error) {
	var req localapi.CompleteRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Outcome != "done" && req.Outcome != "failed" && req.Outcome != "rejected" {
		return nil, apiErr(localapi.CodeBadRequest, "outcome must be done, failed or rejected")
	}
	m, err := n.findInbox(req.MsgID)
	if err != nil {
		return nil, err
	}
	if m.State == envelope.RxAvailable {
		if err := n.take(m); err != nil {
			return nil, err
		}
	} else if m.State != envelope.RxTaken {
		return nil, apiErr(localapi.CodeConflict, "message %s is %s", m.MsgID, m.State)
	}
	err = n.st.UpdateIn(m.From, m.MsgID, func(r *store.InRecord) error {
		r.Outcome, r.OutcomeAt, r.OutcomeDetail = req.Outcome, ids.Now(), req.Text
		r.SetState(envelope.RxCompleted, "complete: "+req.Outcome)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if m.IdempotencyKey != "" {
		_ = n.st.WithInbox(func(tx *store.InboxTx) error {
			if ir, ok := tx.Idem(m.From, m.IdempotencyKey); ok && ir.MsgID == m.MsgID {
				ir.Outcome, ir.Detail = req.Outcome, req.Text
				return tx.PutIdem(ir)
			}
			return nil
		})
	}
	n.enqueueReceipt(m.From, m.MsgID, envelope.StageOutcome, req.Outcome, req.Text)
	m, _ = n.st.FindIn(req.MsgID)
	return inboxItem(m), nil
}

// StatusOf renders an outbox row for status output.
func StatusOf(o *store.OutRecord) localapi.Status {
	st := localapi.Status{MsgID: o.MsgID, Peer: o.Peer, Kind: string(o.Kind), State: string(o.State), Attempts: o.Attempts,
		Path: o.Path, CreatedAt: o.CreatedAt, Deadline: ids.Format(o.Deadline), AcceptedAt: o.AcceptedAt,
		ProcessedAt: o.ProcessedAt, Outcome: o.Outcome, OutcomeDetail: o.OutcomeDetail, Reason: o.Reason,
		ReceiptStages: o.ReceiptStages, CorrelationID: o.CorrelationID, IdempotencyKey: o.IdempotencyKey}
	if st.ReceiptStages == nil {
		st.ReceiptStages = []string{}
	}
	if o.RetryCount > 0 {
		st.RetryCount = o.RetryCount
		if o.State.Undelivered() && !o.NextAttempt.IsZero() {
			st.NextAttempt = ids.Format(o.NextAttempt)
		}
	}
	return st
}

func (n *Node) statusOf(o *store.OutRecord) localapi.Status {
	s := StatusOf(o)
	if len(o.BlobHashes) > 0 && (o.State == envelope.Accepted || o.State == envelope.BlobWaiting) {
		s.BlobWait, s.BlobWaitAgeS = n.OutboundWait(o, time.Now())
	}
	return s
}

func (n *Node) apiStatus(r *http.Request) (any, error) {
	q := r.URL.Query()
	id, corr, all := q.Get("msg_id"), q.Get("corr"), q.Get("all") != ""
	if id != "" {
		o, ok := n.st.GetOut(id)
		if !ok {
			return nil, apiErr(localapi.CodeNotFound, "no outbox message %s", id)
		}
		return []localapi.Status{n.statusOf(o)}, nil
	}
	res := []localapi.Status{}
	for _, o := range n.st.ListOut(func(o *store.OutRecord) bool {
		return (all || !o.IsReceipt) && (corr == "" || o.CorrelationID == corr)
	}) {
		res = append(res, n.statusOf(o))
	}
	return res, nil
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return ids.Format(t)
}

// pathInfo reports mode and evidence for one peer.
func (n *Node) pathInfo(id string) localapi.PathInfo {
	p, ok := n.peer(id)
	if !ok {
		return localapi.PathInfo{Peer: id, Mode: string(pairmode.NoPathDeclared), Reason: "not a peer"}
	}
	now := time.Now()
	n.mu.Lock()
	mode := n.updateModeLocked(p, now)
	ev := n.evidenceLocked(p, now)
	pi := localapi.PathInfo{Peer: id, Mode: string(mode), Reason: p.modeReason, ModeSince: fmtTime(p.modeSince),
		PeerListens: ev.PeerListens, SelfListens: ev.SelfListens, LastDialOK: fmtTime(p.lastDialOK),
		LastDialFail: fmtTime(p.lastDialFail), LastRefused: fmtTime(p.lastRefused), LastError: p.lastErr,
		LastErrorKind: p.lastErrKind, LastContact: fmtTime(p.lastContact),
		PeerRosterSeq: p.peerRosterSeq, FirstContact: p.firstContactDone}
	latest := p.lastDialOK
	for _, t := range []time.Time{p.lastDialFail, p.lastRefused, p.lastContact} {
		if t.After(latest) {
			latest = t
		}
	}
	heard := p.lastDialOK
	if p.lastContact.After(heard) {
		heard = p.lastContact
	}
	n.mu.Unlock()
	pi.EvidenceAgeS = ageS(latest, now)
	pi.Verdict = string(probe.VerdictFor(ageS(heard, now)))
	pi.OutboxPending = n.pendingCount(id, true)
	return pi
}

func (n *Node) apiPeers(r *http.Request) (any, error) {
	res := []localapi.PathInfo{}
	rr, _ := n.rs.Current()
	for _, rn := range rr.Nodes {
		if rn.ID != n.cfg.NodeID {
			res = append(res, n.pathInfo(rn.ID))
		}
	}
	return res, nil
}

func (n *Node) apiReach(r *http.Request) (any, error) {
	id := r.PathValue("peer")
	if _, ok := n.peer(id); !ok {
		return nil, apiErr(localapi.CodeUnknownPeer, "%q is not a peer", id)
	}
	return n.pathInfo(id), nil
}

func (n *Node) apiHealth(r *http.Request) (any, error) {
	now := time.Now()
	var last time.Time
	n.mu.Lock()
	for _, p := range n.peers {
		// Observed means the peer dialled me, or answered my sync (which it
		// records as contact from me); either is a peer's observation.
		for _, t := range []time.Time{p.lastContact, p.lastSync} {
			if t.After(last) {
				last = t
			}
		}
	}
	n.mu.Unlock()
	age := ageS(last, now)
	return map[string]any{"node": n.cfg.NodeID, "observed_by_peer_age_s": age,
		"ok": age >= 0 && age <= 3*probe.IntervalSec, "roster_seq": n.rs.Seq(), "roster_fork": n.rs.Fork() != nil,
		"uptime_s": int64(now.Sub(n.start) / time.Second), "max_rss_bytes": maxRSSBytes()}, nil
}
