package daemon

// Sender-push half of SPEC 6 and the BLOB_WAITING state.
//
// Direction follows the pair mode, like envelopes: if the receiver can dial
// the sender it pulls (GET with Range, blob.go). If only the sender can dial
// (the sender's mode toward the receiver is I_DIAL) the sender pushes:
//
//   POST /v1/blob/push {hash, msg_id, size, wrap}   -> {session, offset, done}
//   PUT  /v1/blob/<hash>?offset=n  body: frames       -> {offset, done, error}
//
// The transfer key is random per push session and wrapped to the receiver's
// X25519 key in the signed session request. The PUT body uses the same 1 MiB
// ChaCha20-Poly1305 frames as a GET response, the receiver commits them with
// the same code, resumes from blobs/partial/<hash>.part.json, and checks the
// SHA-256 before the message becomes AVAILABLE.
//
// A message whose blob makes no progress for blobStallGrace moves to
// BLOB_WAITING on whichever side is affected, with a logged reason; it goes
// back to ACCEPTED when bytes move again.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/blob"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/pairmode"
	"github.com/mmini-bot/a2a/internal/store"
)

// FaultNoBlobPush is a test-only fault: the sender never pushes blobs, so a
// receiver that cannot dial it is stuck and must say so (BLOB_WAITING test).
const FaultNoBlobPush = "A2A_FAULT_NO_BLOB_PUSH"

const (
	blobStallGrace   = 15 * time.Second
	blobWaitLogEvery = time.Minute
)

type pushSession struct {
	peer, hash, msgID string
	key               []byte
	size              int64
	expires           time.Time
}

type pushRequest struct {
	Hash  string            `json:"hash"`
	MsgID string            `json:"msg_id"`
	Size  int64             `json:"size"`
	Wrap  *envelope.Payload `json:"wrap"`
}

type pushResponse struct {
	Session string `json:"session"`
	Offset  int64  `json:"offset"`
	Done    bool   `json:"done"`
}

type putResponse struct {
	Offset int64  `json:"offset"`
	Done   bool   `json:"done"`
	Error  string `json:"error,omitempty"`
}

// handleBlobPush opens a push session for a blob that a message this node
// accepted from the caller references; it answers with the committed offset.
func (n *Node) handleBlobPush(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	var req pushRequest
	if json.Unmarshal(body, &req) != nil || !blob.ValidHash(req.Hash) || req.Wrap == nil {
		http.Error(w, "bad push request", http.StatusBadRequest)
		return
	}
	var rec *store.InRecord
	_ = n.st.WithInbox(func(tx *store.InboxTx) error {
		rec, _ = tx.Get(peerID, req.MsgID)
		return nil
	})
	referenced := false
	if rec != nil && ordinaryIn(rec) && !rec.Rejected {
		for _, ref := range rec.BlobRefs {
			if ref.Hash == req.Hash && ref.Size == req.Size {
				referenced = true
			}
		}
	}
	if !referenced {
		n.log.Warn("blob push refused: no accepted message from this peer references it", "peer", peerID, "hash", req.Hash, "msg_id", req.MsgID)
		http.Error(w, "no accepted message from you references this blob", http.StatusForbidden)
		return
	}
	if time.Now().After(rec.Deadline) {
		http.Error(w, "message past its deadline", http.StatusGone)
		return
	}
	if blob.Has(n.dataDir, req.Hash) {
		n.markAvailable(peerID, req.MsgID)
		n.writeSigned(w, r, peerID, f.Nonce, pushResponse{Done: true})
		return
	}
	key, err := envelope.Open(req.Wrap, n.keys.Enc)
	if err != nil || len(key) != 32 {
		http.Error(w, "cannot unwrap transfer key", http.StatusBadRequest)
		return
	}
	part, err := blob.LoadPartial(n.dataDir, req.Hash, req.Size, peerID, req.MsgID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	part.Sessions++
	if err := blob.SavePartial(n.dataDir, part); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sid := ids.Random(16)
	n.blobs.mu.Lock()
	now := time.Now()
	for id, s := range n.blobs.pushSessions {
		if now.After(s.expires) {
			delete(n.blobs.pushSessions, id)
		}
	}
	n.blobs.pushSessions[sid] = &pushSession{peer: peerID, hash: req.Hash, msgID: req.MsgID, key: key, size: req.Size,
		expires: now.Add(blobSessionTTL)}
	n.blobs.mu.Unlock()
	n.log.Info("blob push session opened", "peer", peerID, "hash", req.Hash, "msg_id", req.MsgID, "committed_offset", part.Offset, "size", req.Size)
	n.writeSigned(w, r, peerID, f.Nonce, pushResponse{Session: sid, Offset: part.Offset})
}

// handleBlobPut receives pushed frames from the committed offset. The body is
// streamed, so the A2A-Auth request signature covers the headers (body hash
// of an empty body); every chunk is authenticated by the session key, which
// arrived wrapped to this node in the signed session request.
// blobPutSelector rebuilds the signed selector of a blob PUT: the session and
// the offset are part of the signature, so a captured PUT cannot be re-pointed
// at another offset.
func blobPutSelector(r *http.Request) string {
	return auth.Selector("session", r.Header.Get(headerSession), "offset", r.URL.Query().Get("offset"))
}

func (n *Node) handleBlobPut(w http.ResponseWriter, r *http.Request, peerID string, _ []byte, f *auth.Fields) {
	sid := r.Header.Get(headerSession)
	rawOff := r.URL.Query().Get("offset")
	hash := r.PathValue("hash")
	n.blobs.mu.Lock()
	s, ok := n.blobs.pushSessions[sid]
	n.blobs.mu.Unlock()
	if !ok || s.peer != peerID || s.hash != hash || time.Now().After(s.expires) {
		http.Error(w, "unknown or expired push session", http.StatusNotFound)
		return
	}
	off, err := strconv.ParseInt(rawOff, 10, 64)
	if err != nil || off < 0 {
		http.Error(w, "offset must be a committed byte offset", http.StatusBadRequest)
		return
	}
	if !n.lockReceive(hash) {
		http.Error(w, errReceiveBusy.Error(), http.StatusConflict)
		return
	}
	defer n.unlockReceive(hash)
	part, err := blob.LoadPartial(n.dataDir, hash, s.size, peerID, s.msgID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if off != part.Offset {
		// The sender is not at our resume point: tell it where to continue.
		n.writeSigned(w, r, peerID, f.Nonce, putResponse{Offset: part.Offset})
		return
	}
	file, err := n.openPartial(part)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	c, err := blob.NewCipher(s.key, hash)
	if err != nil {
		file.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cerr := n.commitFrames(r.Body, file, part, c)
	file.Close()
	errS := ""
	if cerr != nil {
		errS = cerr.Error()
	}
	n.log.Info("blob push received", "peer", peerID, "hash", hash, "msg_id", s.msgID, "range_start", off,
		"end_offset", part.Offset, "size", part.Size, "wire_bytes_total", part.WireBytes, "err", errS)
	resp := putResponse{Offset: part.Offset, Error: errS}
	if cerr == nil && part.Offset == part.Size {
		if ferr := n.finishBlob(peerID, s.msgID, part, "push"); ferr != nil {
			resp = putResponse{Offset: 0, Error: ferr.Error()}
			_ = n.st.UpdateIn(peerID, s.msgID, func(r *store.InRecord) error {
				if !ordinaryIn(r) {
					return envelope.ErrProtectedNotEnabled
				}
				r.BlobError = ferr.Error()
				return nil
			})
		} else {
			resp.Done = true
			n.markAvailable(peerID, s.msgID)
		}
	}
	n.writeSigned(w, r, peerID, f.Nonce, resp)
}

// pushLoop pushes blobs for accepted messages when this node is the only
// side that can dial (mode I_DIAL), and watches every outgoing blob for stalls.
func (n *Node) pushLoop(ctx context.Context) {
	if !sleepUntil(ctx, n.firstAt) {
		return
	}
	if n.blobs.faultNoPush {
		n.log.Warn("test fault armed: this node never pushes blobs", "fault", FaultNoBlobPush)
	}
	t := time.NewTicker(blobScanEvery)
	defer t.Stop()
	for {
		n.pushScan(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-n.blobs.wake:
		}
	}
}

func (n *Node) pushScan(ctx context.Context) {
	now := time.Now()
	for _, o := range n.st.ListOut(func(o *store.OutRecord) bool {
		return ordinaryOut(o) && !o.IsReceipt && len(o.BlobHashes) > 0 && (o.State == envelope.Accepted || o.State == envelope.BlobWaiting) &&
			now.Before(o.Deadline)
	}) {
		n.senderStall(o, now)
		if n.blobs.faultNoPush || n.Mode(o.Peer) != pairmode.IDial {
			continue
		}
		for _, h := range o.BlobHashes {
			key := o.Peer + "/" + h
			n.blobs.mu.Lock()
			skip := n.blobs.txDone[key] || n.blobs.pushBusy[key] || now.Before(n.blobs.pushRetry[key])
			if !skip {
				n.blobs.pushBusy[key] = true
			}
			n.blobs.mu.Unlock()
			if skip {
				continue
			}
			o, h := o, h
			n.wg.Add(1)
			go func() {
				defer n.wg.Done()
				err := n.pushBlob(ctx, o, h)
				n.blobs.mu.Lock()
				defer n.blobs.mu.Unlock()
				delete(n.blobs.pushBusy, key)
				if err == nil {
					delete(n.blobs.pushFails, key)
					delete(n.blobs.pushErr, key)
					return
				}
				if ctx.Err() != nil {
					return
				}
				d := n.boundedBackoff(exchange.Backoff(n.blobs.pushFails[key]))
				if d < time.Second {
					d = time.Second
				}
				n.blobs.pushFails[key]++
				n.blobs.pushRetry[key] = time.Now().Add(d)
				n.blobs.pushErr[key] = err.Error()
				n.log.Info("blob push failed", "peer", o.Peer, "hash", h, "msg_id", o.MsgID, "err", err.Error(),
					"failures", n.blobs.pushFails[key], "retry_in", d.Round(time.Millisecond).String())
			}()
		}
	}
}

// pushBlob opens a push session and sends frames until the receiver reports
// the blob verified.
func (n *Node) pushBlob(ctx context.Context, o *store.OutRecord, hash string) error {
	p, ok := n.peer(o.Peer)
	rn, ok2 := n.rosterNode(o.Peer)
	if !ok || !ok2 {
		return fmt.Errorf("%s is not a peer", o.Peer)
	}
	encPub, err := identity.ParseEncKey(rn.EncKey)
	if err != nil {
		return err
	}
	fi, err := os.Stat(blob.Path(n.dataDir, hash))
	if err != nil {
		return fmt.Errorf("blob not in local store: %w", err)
	}
	key := blob.NewKey()
	wrap, err := envelope.Seal(key, "application/octet-stream", encPub, identity.Fingerprint(encPub.Bytes()))
	if err != nil {
		return err
	}
	body, _ := json.Marshal(pushRequest{Hash: hash, MsgID: o.MsgID, Size: fi.Size(), Wrap: wrap})
	rb, err := n.call(ctx, p, http.MethodPost, "/v1/blob/push", body)
	if err != nil {
		return err
	}
	var ps pushResponse
	if err := json.Unmarshal(rb, &ps); err != nil {
		return errors.New("bad push session response")
	}
	txKey := o.Peer + "/" + hash
	if ps.Done {
		n.blobs.mu.Lock()
		n.blobs.txDone[txKey] = true
		n.blobs.mu.Unlock()
		n.log.Info("blob push: receiver already has the blob", "peer", o.Peer, "hash", hash, "msg_id", o.MsgID)
		return nil
	}
	event := "blob push start"
	if ps.Offset > 0 {
		event = "blob push resume"
	}
	n.log.Info(event, "peer", o.Peer, "hash", hash, "msg_id", o.MsgID, "offset", ps.Offset, "size", fi.Size())
	c, err := blob.NewCipher(key, hash)
	if err != nil {
		return err
	}
	off, still := ps.Offset, 0
	for {
		pr, err := n.blobPut(ctx, p, rn.TLSSPKI, hash, ps.Session, off, c, fi.Size())
		if err != nil {
			return err
		}
		if pr.Error != "" {
			return errors.New("receiver: " + pr.Error)
		}
		if pr.Done {
			n.blobs.mu.Lock()
			n.blobs.txDone[txKey] = true
			n.blobs.txMoved[txKey] = time.Now()
			total := n.blobs.pushed[hash]
			n.blobs.mu.Unlock()
			n.log.Info("blob pushed and verified by receiver", "peer", o.Peer, "hash", hash, "msg_id", o.MsgID,
				"size", fi.Size(), "pushed_wire_bytes_total", total)
			return nil
		}
		if pr.Offset <= off {
			if still++; still > 2 {
				return fmt.Errorf("receiver made no progress at offset %d", off)
			}
		} else {
			// Progress is what the receiver committed, not what was sent.
			still = 0
			n.blobs.mu.Lock()
			n.blobs.txMoved[txKey] = time.Now()
			n.blobs.mu.Unlock()
		}
		off = pr.Offset
	}
}

// frameReader produces PUT body frames lazily from the committed offset, for
// at most blobServeWindow, and counts every byte handed to the transport.
type frameReader struct {
	n           *Node
	f           *os.File
	c           *blob.Cipher
	hash, txKey string
	off, size   int64
	until       time.Time
	buf, chunk  []byte
	end         int64 // offset after the last frame produced
}

func (fr *frameReader) Read(p []byte) (int, error) {
	for len(fr.buf) == 0 {
		if fr.off >= fr.size || time.Now().After(fr.until) {
			return 0, io.EOF
		}
		idx := fr.off / blob.ChunkSize
		ln := blob.ChunkLen(fr.size, idx)
		if _, err := fr.f.ReadAt(fr.chunk[:ln], fr.off); err != nil && err != io.EOF {
			return 0, err
		}
		if idx == fr.n.blobs.faultChunk {
			fr.chunk[0] ^= 0xff
		}
		ct := fr.c.SealChunk(idx, fr.chunk[:ln])
		if idx == fr.n.blobs.faultShort && ln > 1 {
			// Declare the real chunk length but seal one byte less (T12).
			ct = fr.c.SealChunkWithDeclaredLength(idx, ln, fr.chunk[:ln-1])
			fr.n.log.Warn("FAULT: pushing a blob chunk shorter than its declared length", "hash", fr.hash, "chunk", idx, "declared", ln, "sealed", ln-1)
		}
		fr.buf = binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(ct)), uint32(len(ct)))
		fr.buf = append(fr.buf, ct...)
		fr.off += int64(ln)
		fr.end = fr.off
	}
	k := copy(p, fr.buf)
	fr.buf = fr.buf[k:]
	fr.n.blobs.mu.Lock()
	fr.n.blobs.pushed[fr.hash] += int64(k) // bytes handed to the transport (the wire count)
	fr.n.blobs.mu.Unlock()
	return k, nil
}

// blobPut sends one PUT window and returns the receiver's committed offset.
func (n *Node) blobPut(ctx context.Context, p *peer, pin, hash, sid string, off int64, c *blob.Cipher, size int64) (*putResponse, error) {
	rn, ok := n.rosterNode(p.id)
	if !ok || len(rn.Listen) == 0 {
		return nil, errors.New("receiver has no listen address")
	}
	f, err := os.Open(blob.Path(n.dataDir, hash))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	select {
	case n.outSem <- struct{}{}:
		defer func() { <-n.outSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	client := n.httpClient(p, pin)
	began := time.Now()
	pr, err := n.blobPutOnce(ctx, client, rn.Listen, p, hash, sid, off, c, size, f)
	if err != nil {
		n.exchangeFailed(p.id, "blob-put", began, err)
	} else {
		n.exchangeOK(p.id, "blob-put")
	}
	return pr, err
}

func (n *Node) blobPutOnce(ctx context.Context, client *http.Client, listen []string, p *peer, hash, sid string, off int64,
	c *blob.Cipher, size int64, f *os.File) (*putResponse, error) {
	path := "/v1/blob/" + hash
	var lastErr error
	for _, base := range listen {
		if err := endpointAllowed(base); err != nil {
			lastErr = err
			continue
		}
		u, err := url.Parse(strings.TrimRight(base, "/") + path + "?offset=" + strconv.FormatInt(off, 10))
		if err != nil {
			lastErr = err
			continue
		}
		fr := &frameReader{n: n, f: f, c: c, hash: hash, txKey: p.id + "/" + hash, off: off, size: size,
			until: time.Now().Add(blobServeWindow), chunk: make([]byte, blob.ChunkSize)}
		sel := auth.Selector("session", sid, "offset", strconv.FormatInt(off, 10))
		hdr, nonce := auth.SignRequestSelector(n.keys, http.MethodPut, path, sel, nil, p.id)
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), fr)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set(auth.HeaderName, hdr)
		req.Header.Set(headerSession, sid)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		rb, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("PUT %s: HTTP %d: %s", path, resp.StatusCode, bytes.TrimSpace(rb))
		}
		if err := auth.VerifyResponse(resp.Header.Get(auth.HeaderName), http.MethodPut, path, rb, n.cfg.NodeID, p.id, nonce, n.keyLookup); err != nil {
			return nil, err
		}
		var pr putResponse
		if err := json.Unmarshal(rb, &pr); err != nil {
			return nil, err
		}
		n.log.Info("blob push window", "peer", p.id, "hash", hash, "range_start", off, "sent_to", fr.end,
			"receiver_committed", pr.Offset, "done", pr.Done)
		return &pr, nil
	}
	return nil, lastErr
}

// ---- BLOB_WAITING: stall detection and the human-readable reason ----

func parseTime(s string) time.Time {
	t, _ := ids.Parse(s)
	return t
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// rxState returns bytes held and the last time blob bytes arrived.
func (n *Node) rxState(rec *store.InRecord) (have, total int64, last time.Time) {
	last = parseTime(rec.FirstSeen)
	for _, ref := range rec.BlobRefs {
		total += ref.Size
		if blob.Has(n.dataDir, ref.Hash) {
			have += ref.Size
			continue
		}
		if p, err := blob.LoadPartial(n.dataDir, ref.Hash, ref.Size, rec.From, rec.MsgID); err == nil {
			have += p.Offset
			last = later(last, parseTime(p.CommittedAt))
		}
		n.blobs.mu.Lock()
		last = later(last, n.blobs.rxProgress[ref.Hash])
		n.blobs.mu.Unlock()
	}
	return have, total, last
}

// InboundWait describes why an incoming file message is not AVAILABLE.
func (n *Node) InboundWait(rec *store.InRecord, now time.Time) (string, int64) {
	have, total, last := n.rxState(rec)
	m := n.Mode(rec.From)
	idle := int64(now.Sub(last) / time.Second)
	age := int64(now.Sub(parseTime(rec.FirstSeen)) / time.Second)
	var why string
	if m == pairmode.Duplex || m == pairmode.IDial {
		why = fmt.Sprintf("no blob here yet: this node pulls it from %s (mode %s); %d of %d bytes here; no progress for %ds",
			rec.From, m, have, total, idle)
	} else {
		why = fmt.Sprintf("no blob here yet: this node cannot dial %s (mode %s), so %s must push it; %d of %d bytes here; nothing received for %ds",
			rec.From, m, rec.From, have, total, idle)
	}
	if rec.BlobError != "" {
		why += "; last error: " + rec.BlobError
	}
	return why, age
}

func (n *Node) receiverStall(rec *store.InRecord, now time.Time) {
	_, _, last := n.rxState(rec)
	stalled := now.Sub(last) > blobStallGrace
	key := "in/" + rec.From + "/" + rec.MsgID
	why, age := n.InboundWait(rec, now)
	switch {
	case rec.State == envelope.RxAccepted && stalled:
		_ = n.st.UpdateIn(rec.From, rec.MsgID, func(r *store.InRecord) error {
			if !ordinaryIn(r) {
				return envelope.ErrProtectedNotEnabled
			}

			if r.State == envelope.RxAccepted {
				r.SetState(envelope.RxBlobWaiting, why)
			}
			return nil
		})
		n.log.Warn("blob waiting", "side", "receiver", "msg_id", rec.MsgID, "peer", rec.From, "waiting_s", age, "reason", why)
		n.blobs.mu.Lock()
		n.blobs.waitLogged[key] = now
		n.blobs.mu.Unlock()
	case rec.State == envelope.RxBlobWaiting && !stalled:
		_ = n.st.UpdateIn(rec.From, rec.MsgID, func(r *store.InRecord) error {
			if !ordinaryIn(r) {
				return envelope.ErrProtectedNotEnabled
			}

			if r.State == envelope.RxBlobWaiting {
				r.SetState(envelope.RxAccepted, "blob bytes arriving again")
			}
			return nil
		})
		n.log.Info("blob moving again", "side", "receiver", "msg_id", rec.MsgID, "peer", rec.From)
	case rec.State == envelope.RxBlobWaiting:
		n.blobs.mu.Lock()
		due := now.Sub(n.blobs.waitLogged[key]) >= blobWaitLogEvery
		if due {
			n.blobs.waitLogged[key] = now
		}
		n.blobs.mu.Unlock()
		if due {
			n.log.Warn("blob still waiting", "side", "receiver", "msg_id", rec.MsgID, "peer", rec.From, "waiting_s", age, "reason", why)
		}
	}
}

// txState: whether every blob was sent (or verified) and when bytes last moved.
func (n *Node) txState(o *store.OutRecord) (done bool, last time.Time, pushErr string) {
	last = later(parseTime(o.CreatedAt), parseTime(o.AcceptedAt))
	done = true
	n.blobs.mu.Lock()
	defer n.blobs.mu.Unlock()
	for _, h := range o.BlobHashes {
		k := o.Peer + "/" + h
		if !n.blobs.txDone[k] {
			done = false
		}
		last = later(last, n.blobs.txMoved[k])
		if e := n.blobs.pushErr[k]; e != "" {
			pushErr = e
		}
	}
	return done, last, pushErr
}

// OutboundWait describes why an outgoing file message's blob is not moving.
func (n *Node) OutboundWait(o *store.OutRecord, now time.Time) (string, int64) {
	done, last, pushErr := n.txState(o)
	if done {
		return "", 0
	}
	m := n.Mode(o.Peer)
	idle := int64(now.Sub(last) / time.Second)
	age := int64(now.Sub(later(parseTime(o.CreatedAt), parseTime(o.AcceptedAt))) / time.Second)
	var why string
	switch m {
	case pairmode.IDial:
		why = fmt.Sprintf("%s cannot dial this node (mode I_DIAL), so this node must push the blob; no blob bytes moved for %ds", o.Peer, idle)
		if n.blobs.faultNoPush {
			why += "; pushing is disabled by test fault " + FaultNoBlobPush
		}
	case pairmode.Duplex, pairmode.TheyDial:
		why = fmt.Sprintf("%s must pull the blob from this node (mode %s); no blob bytes served for %ds", o.Peer, m, idle)
	default:
		why = fmt.Sprintf("no path to %s (mode %s); the blob cannot move; idle %ds", o.Peer, m, idle)
	}
	if pushErr != "" {
		why += "; last push error: " + pushErr
	}
	return why, age
}

func (n *Node) senderStall(o *store.OutRecord, now time.Time) {
	done, last, _ := n.txState(o)
	key := "out/" + o.MsgID
	if done || now.Sub(last) <= blobStallGrace {
		if o.State == envelope.BlobWaiting {
			n.outboxWritten(o.MsgID, "blob moving again", n.st.UpdateOut(o.MsgID, func(r *store.OutRecord) error {
				if !ordinaryOut(r) {
					return envelope.ErrProtectedNotEnabled
				}

				if r.State == envelope.BlobWaiting {
					r.SetState(envelope.Accepted, "blob moving again")
				}
				return nil
			}))
			n.log.Info("blob moving again", "side", "sender", "msg_id", o.MsgID, "peer", o.Peer, "all_sent", done)
		}
		return
	}
	why, age := n.OutboundWait(o, now)
	if o.State == envelope.Accepted {
		n.outboxWritten(o.MsgID, "blob waiting", n.st.UpdateOut(o.MsgID, func(r *store.OutRecord) error {
			if !ordinaryOut(r) {
				return envelope.ErrProtectedNotEnabled
			}

			if r.State == envelope.Accepted {
				r.SetState(envelope.BlobWaiting, why)
			}
			return nil
		}))
		n.log.Warn("blob waiting", "side", "sender", "msg_id", o.MsgID, "peer", o.Peer, "waiting_s", age, "reason", why)
		n.blobs.mu.Lock()
		n.blobs.waitLogged[key] = now
		n.blobs.mu.Unlock()
		return
	}
	n.blobs.mu.Lock()
	due := now.Sub(n.blobs.waitLogged[key]) >= blobWaitLogEvery
	if due {
		n.blobs.waitLogged[key] = now
	}
	n.blobs.mu.Unlock()
	if due {
		n.log.Warn("blob still waiting", "side", "sender", "msg_id", o.MsgID, "peer", o.Peer, "waiting_s", age, "reason", why)
	}
}
