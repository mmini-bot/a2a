package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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

// FaultCorruptBlobChunk is a test-only fault: the sender flips one byte of
// this chunk index (plaintext, before encryption) every time it serves it, so
// every chunk authenticates but the assembled blob fails SHA-256 (T3 control).
const FaultCorruptBlobChunk = "A2A_FAULT_CORRUPT_BLOB_CHUNK"

// FaultShortBlobChunk is a test-only fault: the sender seals this chunk index
// with one byte less plaintext than the length its associated data declares.
// The frame authenticates (the sender holds the key) but its plaintext is not
// the length the receiver is expecting, so a correct receiver must refuse the
// whole transfer (T12).
const FaultShortBlobChunk = "A2A_FAULT_SHORT_BLOB_CHUNK"

const (
	blobSessionTTL  = time.Hour
	blobServeWindow = 10 * time.Second // one GET response never runs longer
	blobScanEvery   = 2 * time.Second
	headerSession   = "A2A-Blob-Session"
	headerStart     = "A2A-Blob-Start"
)

// blobAuthRecheckEvery is how often a running GET re-checks that its message
// is still live and its peer still in the roster.
const blobAuthRecheckEvery = time.Second

// errBlobRevoked ends a response whose grant was withdrawn while it streamed.
var errBlobRevoked = errors.New("the blob grant was withdrawn mid-stream")

type blobSession struct {
	peer, hash, msgID string
	key               []byte
	size              int64
	expires           time.Time
}

// blobState is the blob mover's in-memory state.
type blobState struct {
	mu         sync.Mutex
	sessions   map[string]*blobSession // pull sessions this node serves
	inProgress map[string]bool
	failures   map[string]int
	retryAt    map[string]time.Time
	served     map[string]int64 // frame bytes written in /v1/blob GET responses, per hash
	received   map[string]int64 // frame bytes committed from GET or PUT, per hash
	wake       chan struct{}
	faultChunk int64
	faultShort int64

	// receiver side
	pushSessions map[string]*pushSession // push sessions this node accepts
	receiving    map[string]bool         // hash -> one writer (pull or push) at a time
	rxProgress   map[string]time.Time    // hash -> last committed chunk
	// sender side
	pushed      map[string]int64     // frame bytes sent in PUT bodies, per hash
	txMoved     map[string]time.Time // peer/hash -> last blob bytes sent (GET or PUT)
	txDone      map[string]bool      // peer/hash -> every byte sent (pull) or verified (push)
	pushBusy    map[string]bool
	pushRetry   map[string]time.Time
	pushFails   map[string]int
	pushErr     map[string]string
	waitLogged  map[string]time.Time
	faultNoPush bool
}

func newBlobState() *blobState {
	bs := &blobState{sessions: map[string]*blobSession{}, inProgress: map[string]bool{}, failures: map[string]int{},
		retryAt: map[string]time.Time{}, served: map[string]int64{}, received: map[string]int64{},
		wake: make(chan struct{}, 1), faultChunk: -1, faultShort: -1,
		pushSessions: map[string]*pushSession{}, receiving: map[string]bool{}, rxProgress: map[string]time.Time{},
		pushed: map[string]int64{}, txMoved: map[string]time.Time{}, txDone: map[string]bool{},
		pushBusy: map[string]bool{}, pushRetry: map[string]time.Time{}, pushFails: map[string]int{},
		pushErr: map[string]string{}, waitLogged: map[string]time.Time{}}
	if v, err := strconv.ParseInt(os.Getenv(FaultCorruptBlobChunk), 10, 64); err == nil && v >= 0 {
		bs.faultChunk = v
	}
	if v, err := strconv.ParseInt(os.Getenv(FaultShortBlobChunk), 10, 64); err == nil && v >= 0 {
		bs.faultShort = v
	}
	bs.faultNoPush = os.Getenv(FaultNoBlobPush) == "1"
	return bs
}

// lockReceive gives one writer (pull or push) exclusive use of a partial.
func (n *Node) lockReceive(hash string) bool {
	n.blobs.mu.Lock()
	defer n.blobs.mu.Unlock()
	if n.blobs.receiving[hash] {
		return false
	}
	n.blobs.receiving[hash] = true
	return true
}

func (n *Node) unlockReceive(hash string) {
	n.blobs.mu.Lock()
	delete(n.blobs.receiving, hash)
	n.blobs.mu.Unlock()
}

// commitFrames reads encrypted frames from r and commits each chunk at the
// partial's offset: write, fsync, then the resume point. It returns at a
// clean end of stream or when the blob is complete. Any frame it cannot accept
// whole ends the call with an error and leaves the resume point where it was;
// it never writes part of a chunk and keeps going.
func (n *Node) commitFrames(r io.Reader, f *os.File, part *blob.Partial, c *blob.Cipher) error {
	for part.Offset < part.Size {
		// The resume point must be a chunk boundary, and the chunk that starts
		// there must end inside the blob. A correct transfer always leaves it
		// so; anything else would put the next chunk in the wrong place.
		idx := part.Offset / blob.ChunkSize
		want := blob.ChunkLen(part.Size, idx)
		if want <= 0 || part.Offset+int64(want) > part.Size {
			return fmt.Errorf("chunk %d of %d bytes at offset %d would run past the end of the blob (%d bytes); refusing it",
				idx, want, part.Offset, part.Size)
		}
		if part.Offset%blob.ChunkSize != 0 {
			return fmt.Errorf("resume point %d is not on a chunk boundary; refusing to continue the transfer", part.Offset)
		}
		ct, err := blob.ReadFrame(r)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		plain, err := c.OpenChunk(idx, want, ct)
		if err != nil {
			return err
		}
		// OpenChunk already refuses any other length. This is the place that
		// moves the resume point, so it checks again rather than trust that.
		if len(plain) != want {
			return fmt.Errorf("chunk %d: plaintext length %d does not match the expected length %d", idx, len(plain), want)
		}
		if _, err := f.WriteAt(plain, part.Offset); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
		// The resume point moves only once the chunk is on disk and the new
		// point is saved; if saving fails, the in-memory state is put back so
		// nobody is told about progress that is not durable.
		before := *part
		part.Offset += int64(want)
		part.WireBytes += int64(4 + len(ct))
		part.CommittedAt = ids.Now()
		if err := blob.SavePartial(n.dataDir, part); err != nil {
			*part = before
			return err
		}
		n.blobs.mu.Lock()
		n.blobs.received[part.Hash] += int64(4 + len(ct))
		n.blobs.rxProgress[part.Hash] = time.Now()
		n.blobs.mu.Unlock()
	}
	return nil
}

// openPartial opens the plaintext-so-far file, dropping any uncommitted tail.
func (n *Node) openPartial(part *blob.Partial) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(blob.PartPath(n.dataDir, part.Hash)), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(blob.PartPath(n.dataDir, part.Hash), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Truncate(part.Offset); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// finishBlob verifies SHA-256 and installs the blob; it reports a mismatch
// loudly and leaves the message where it is.
func (n *Node) finishBlob(from, msgID string, part *blob.Partial, how string) error {
	if err := blob.Finish(n.dataDir, part.Hash, part.Size); err != nil {
		if errors.Is(err, blob.ErrHashMismatch) {
			n.log.Error("blob hash mismatch; message not AVAILABLE, partial deleted, will transfer again from zero",
				"msg_id", msgID, "peer", from, "via", how, "err", err.Error())
			n.audit(map[string]any{"side": "receiver", "event": "blob_hash_mismatch", "msg_id": msgID,
				"peer": from, "hash": part.Hash, "via": how, "err": err.Error()})
		}
		return err
	}
	n.log.Info("blob verified", "msg_id", msgID, "peer", from, "hash", part.Hash, "size", part.Size,
		"wire_bytes", part.WireBytes, "sessions", part.Sessions, "via", how)
	n.audit(map[string]any{"side": "receiver", "event": "blob_verified", "msg_id": msgID, "peer": from,
		"hash": part.Hash, "size": part.Size, "wire_bytes": part.WireBytes, "via": how})
	return nil
}

// markAvailable moves a message to AVAILABLE once every referenced blob is
// in the verified store.
func (n *Node) markAvailable(from, msgID string) {
	bad := ""
	err := n.st.UpdateIn(from, msgID, func(r *store.InRecord) error {
		if !ordinaryIn(r) {
			return envelope.ErrProtectedNotEnabled
		}
		if r.State != envelope.RxAccepted && r.State != envelope.RxBlobWaiting {
			return fmt.Errorf("state is %s", r.State)
		}
		for _, ref := range r.BlobRefs {
			if ok, why := n.blobStored(ref); !ok {
				bad = why
				return errors.New(why)
			}
		}
		r.BlobError, r.BlobVerifiedAt = "", ids.Now()
		r.SetState(envelope.RxAvailable, fmt.Sprintf("all %d blob(s) received and SHA-256 verified", len(r.BlobRefs)))
		return nil
	})
	if err == nil {
		// The row is AVAILABLE now; a waiter that skipped it while the blobs
		// were in flight must look again (after the commit, like every other
		// wake).
		n.inboxWake.notify()
		n.log.Info("message available", "msg_id", msgID, "peer", from)
		return
	}
	if bad != "" {
		// The row stays where it is; the reason is written on it in its own
		// commit, so the operator and the next transfer attempt both see it.
		if uerr := n.st.UpdateIn(from, msgID, func(r *store.InRecord) error {
			if !ordinaryIn(r) {
				return envelope.ErrProtectedNotEnabled
			}
			r.BlobError = bad
			return nil
		}); uerr != nil {
			n.log.Warn("could not record why the message is not available", "msg_id", msgID, "peer", from, "err", uerr.Error())
		}
		n.log.Warn("message not available: a referenced blob is not usable", "msg_id", msgID, "peer", from, "why", bad)
	}
}

func (n *Node) wakeBlobs() {
	select {
	case n.blobs.wake <- struct{}{}:
	default:
	}
}

// sessionRequest / sessionResponse are POST /v1/blob/session.
type sessionRequest struct {
	Hash  string `json:"hash"`
	MsgID string `json:"msg_id"`
}

type sessionResponse struct {
	Session   string            `json:"session"`
	Hash      string            `json:"hash"`
	Size      int64             `json:"size"`
	ChunkSize int               `json:"chunk_size"`
	Wrap      *envelope.Payload `json:"wrap"` // transfer key, sealed to the receiver's X25519 key
}

// mayServe: a blob goes only to a node named as `to` in an unexpired envelope
// that references it (SPEC 6). The grant is per message: the blob is served
// for msgID only while that message is unexpired, so a session opened for one
// message cannot carry another with the same hash, and a message whose peer
// leaves the roster stops being served.
func (n *Node) mayServe(peerID, msgID, hash string) bool {
	if _, ok := n.rosterNode(peerID); !ok {
		return false // the peer is no longer in the roster
	}
	now := time.Now()
	return len(n.st.ListOut(func(o *store.OutRecord) bool {
		if !ordinaryOut(o) || o.MsgID != msgID || o.Peer != peerID || !now.Before(o.Deadline) {
			return false
		}
		for _, h := range o.BlobHashes {
			if h == hash {
				return true
			}
		}
		return false
	})) > 0
}

// blobStored reports whether the verified store holds the blob with the size
// the signed envelope declares. A file under the right content address with
// another size is not that content: it must not be served, and it must not
// make a message AVAILABLE.
func (n *Node) blobStored(ref envelope.BlobRef) (bool, string) {
	fi, err := os.Stat(blob.Path(n.dataDir, ref.Hash))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, "blob missing"
		}
		return false, err.Error()
	}
	if fi.Size() != ref.Size {
		return false, fmt.Sprintf("stored blob is %d bytes, the message declares %d", fi.Size(), ref.Size)
	}
	return true, ""
}

func (n *Node) handleBlobSession(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	var req sessionRequest
	if json.Unmarshal(body, &req) != nil || !blob.ValidHash(req.Hash) {
		http.Error(w, "bad session request", http.StatusBadRequest)
		return
	}
	if !n.mayServe(peerID, req.MsgID, req.Hash) || !blob.Has(n.dataDir, req.Hash) {
		n.log.Warn("blob refused", "peer", peerID, "hash", req.Hash)
		http.Error(w, "not addressed to you", http.StatusForbidden)
		return
	}
	fi, err := os.Stat(blob.Path(n.dataDir, req.Hash))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rn, _ := n.rosterNode(peerID)
	encPub, err := identity.ParseEncKey(rn.EncKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	key := blob.NewKey()
	wrap, err := envelope.Seal(key, "application/octet-stream", encPub, identity.Fingerprint(encPub.Bytes()))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sid := ids.Random(16)
	n.blobs.mu.Lock()
	now := time.Now()
	for id, s := range n.blobs.sessions {
		if now.After(s.expires) {
			delete(n.blobs.sessions, id)
		}
	}
	n.blobs.sessions[sid] = &blobSession{peer: peerID, hash: req.Hash, msgID: req.MsgID, key: key, size: fi.Size(), expires: now.Add(blobSessionTTL)}
	n.blobs.mu.Unlock()
	n.log.Info("blob session opened", "peer", peerID, "hash", req.Hash, "msg_id", req.MsgID, "size", fi.Size())
	n.writeSigned(w, r, peerID, f.Nonce, sessionResponse{Session: sid, Hash: req.Hash, Size: fi.Size(), ChunkSize: blob.ChunkSize, Wrap: wrap})
}

type countingWriter struct {
	w http.ResponseWriter
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	k, err := c.w.Write(p)
	c.n += int64(k)
	return k, err
}

// handleBlobGet streams encrypted chunks from the Range start for at most
// blobServeWindow; the receiver continues with another ranged GET.
// blobGetSelector rebuilds the signed selector of a blob GET from the request
// as received, so a captured GET cannot be re-pointed at other bytes by
// editing its Range header or its session id.
func blobGetSelector(r *http.Request) string {
	return auth.Selector("session", r.Header.Get(headerSession), "msg_id", r.URL.Query().Get("msg_id"),
		"range", r.Header.Get("Range"))
}

func (n *Node) handleBlobGet(w http.ResponseWriter, r *http.Request, peerID string, _ []byte, _ *auth.Fields) {
	hash := r.PathValue("hash")
	sid := r.Header.Get(headerSession)
	msgID := r.URL.Query().Get("msg_id")
	rawRange := r.Header.Get("Range")
	n.blobs.mu.Lock()
	s, ok := n.blobs.sessions[sid]
	n.blobs.mu.Unlock()
	if !ok || s.peer != peerID || s.hash != hash || s.msgID != msgID || time.Now().After(s.expires) {
		http.Error(w, "unknown or expired blob session", http.StatusNotFound)
		return
	}
	if !n.mayServe(peerID, msgID, hash) {
		http.Error(w, "not addressed to you", http.StatusForbidden)
		return
	}
	spec, ok := strings.CutPrefix(rawRange, "bytes=")
	startS, _, _ := strings.Cut(spec, "-")
	start, err := strconv.ParseInt(startS, 10, 64)
	if !ok || err != nil || start < 0 || start >= s.size || start%blob.ChunkSize != 0 {
		http.Error(w, "Range must be bytes=<chunk-aligned offset>-", http.StatusRequestedRangeNotSatisfiable)
		return
	}
	f, err := os.Open(blob.Path(n.dataDir, hash))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer f.Close()
	c, err := blob.NewCipher(s.key, hash)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set(headerStart, strconv.FormatInt(start, 10))
	w.WriteHeader(http.StatusPartialContent)
	rc := http.NewResponseController(w)
	cw := &countingWriter{w: w}
	buf := make([]byte, blob.ChunkSize)
	off, chunks, began, lastAuth := start, 0, time.Now(), time.Now()
	var serveErr error
	for off < s.size && time.Since(began) < blobServeWindow {
		// Every write is bounded, so a peer that stops reading cannot hold the
		// handler open. The deadline is renewed per chunk: a full serve window
		// for each write, no more.
		if err := rc.SetWriteDeadline(time.Now().Add(blobServeWindow)); err != nil {
			serveErr = err
			break
		}
		// The grant is re-checked while the bytes move, at most once a second:
		// a message that expires, or a peer removed from the roster, stops
		// being served inside the same response.
		if time.Since(lastAuth) >= blobAuthRecheckEvery {
			if !n.mayServe(peerID, msgID, hash) {
				serveErr = errBlobRevoked
				n.log.Warn("blob serve stopped: the grant was withdrawn mid-stream", "peer", peerID, "hash", hash, "msg_id", msgID, "offset", off)
				break
			}
			lastAuth = time.Now()
		}
		idx := off / blob.ChunkSize
		ln := blob.ChunkLen(s.size, idx)
		if _, serveErr = f.ReadAt(buf[:ln], off); serveErr != nil && serveErr != io.EOF {
			break
		}
		serveErr = nil
		if idx == n.blobs.faultChunk {
			buf[0] ^= 0xff
			n.log.Warn("FAULT: corrupting blob chunk before encryption", "hash", hash, "chunk", idx)
		}
		ct := c.SealChunk(idx, buf[:ln])
		if idx == n.blobs.faultShort && ln > 1 {
			// Declare the real chunk length but seal one byte less: the frame
			// authenticates and is the wrong size, which a receiver must refuse.
			ct = c.SealChunkWithDeclaredLength(idx, ln, buf[:ln-1])
			n.log.Warn("FAULT: serving a blob chunk shorter than its declared length", "hash", hash, "chunk", idx, "declared", ln, "sealed", ln-1)
		}
		if _, serveErr = blob.WriteFrame(cw, ct); serveErr != nil {
			break
		}
		rc.Flush()
		off += int64(ln)
		chunks++
	}
	n.blobs.mu.Lock()
	n.blobs.served[hash] += cw.n
	total := n.blobs.served[hash]
	if chunks > 0 {
		n.blobs.txMoved[peerID+"/"+hash] = time.Now()
	}
	if off >= s.size && serveErr == nil {
		n.blobs.txDone[peerID+"/"+hash] = true
	}
	n.blobs.mu.Unlock()
	errS := ""
	if serveErr != nil {
		errS = serveErr.Error()
	}
	n.log.Info("blob served", "peer", peerID, "hash", hash, "began", began.UTC().Format(time.RFC3339Nano),
		"range_start", start, "end_offset", off, "chunks", chunks, "wire_bytes", cw.n, "served_total", total, "err", errS)
}

// blobLoop fetches the blobs of ACCEPTED messages (the receiver dials the
// sender with GET + Range when it can, SPEC 6).
func (n *Node) blobLoop(ctx context.Context) {
	if !sleepUntil(ctx, n.firstAt) {
		return
	}
	t := time.NewTicker(blobScanEvery)
	defer t.Stop()
	for {
		n.blobScan(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-n.blobs.wake:
		}
	}
}

func (n *Node) blobScan(ctx context.Context) {
	now := time.Now()
	for _, rec := range n.st.ListIn(func(r *store.InRecord) bool {
		return ordinaryIn(r) && (r.State == envelope.RxAccepted || r.State == envelope.RxBlobWaiting) && len(r.BlobRefs) > 0 && now.Before(r.Deadline)
	}) {
		n.receiverStall(rec, now)
		// The side that can dial moves the blob: pull if this node can dial
		// the sender; otherwise the sender pushes (PUT) and this node waits.
		if m := n.Mode(rec.From); m != pairmode.Duplex && m != pairmode.IDial {
			continue
		}
		key := rec.From + "/" + rec.MsgID
		n.blobs.mu.Lock()
		busy := n.blobs.inProgress[key] || now.Before(n.blobs.retryAt[key])
		if !busy {
			n.blobs.inProgress[key] = true
		}
		n.blobs.mu.Unlock()
		if busy {
			continue
		}
		rec := rec
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			defer func() {
				n.blobs.mu.Lock()
				delete(n.blobs.inProgress, key)
				n.blobs.mu.Unlock()
			}()
			n.fetchMessageBlobs(ctx, rec)
		}()
	}
}

func (n *Node) blobFailed(rec *store.InRecord, err error, backoff bool) {
	key := rec.From + "/" + rec.MsgID
	if backoff {
		n.blobs.mu.Lock()
		d := n.boundedBackoff(exchange.Backoff(n.blobs.failures[key]))
		if d < time.Second {
			d = time.Second
		}
		n.blobs.failures[key]++
		n.blobs.retryAt[key] = time.Now().Add(d)
		n.blobs.mu.Unlock()
	}
	_ = n.st.UpdateIn(rec.From, rec.MsgID, func(r *store.InRecord) error {
		if !ordinaryIn(r) {
			return envelope.ErrProtectedNotEnabled
		}

		r.BlobError = err.Error()
		return nil
	})
}

func (n *Node) fetchMessageBlobs(ctx context.Context, rec *store.InRecord) {
	for _, ref := range rec.BlobRefs {
		if ok, _ := n.blobStored(ref); ok {
			continue
		}
		if err := n.fetchBlob(ctx, rec, ref); err != nil {
			if ctx.Err() != nil || errors.Is(err, errReceiveBusy) {
				return
			}
			if !errors.Is(err, blob.ErrHashMismatch) {
				n.log.Info("blob fetch failed", "msg_id", rec.MsgID, "peer", rec.From, "hash", ref.Hash, "err", err.Error())
			}
			n.blobFailed(rec, err, true)
			return
		}
	}
	n.markAvailable(rec.From, rec.MsgID)
}

// errReceiveBusy: the other transfer direction is writing this blob.
var errReceiveBusy = errors.New("another transfer is writing this blob")

// maxBlobSessionRenewals bounds how many times one attempt replaces a session
// the sender no longer knows, so a sender that never keeps one cannot spin the
// receiver.
const maxBlobSessionRenewals = 3

// fetchBlob resumes (or starts) one blob transfer from its committed offset.
func (n *Node) fetchBlob(ctx context.Context, rec *store.InRecord, ref envelope.BlobRef) error {
	p, ok := n.peer(rec.From)
	if !ok {
		return fmt.Errorf("sender %s is not a peer", rec.From)
	}
	if !n.lockReceive(ref.Hash) {
		return errReceiveBusy
	}
	defer n.unlockReceive(ref.Hash)
	part, err := blob.LoadPartial(n.dataDir, ref.Hash, ref.Size, rec.From, rec.MsgID)
	if err != nil {
		return err
	}
	// Anything after the committed offset was never committed: dropped here.
	f, err := n.openPartial(part)
	if err != nil {
		return err
	}
	defer f.Close()
	event := "blob transfer start"
	if part.Offset > 0 {
		event = "blob transfer resume"
	}
	n.log.Info(event, "msg_id", rec.MsgID, "peer", rec.From, "hash", ref.Hash, "offset", part.Offset, "size", ref.Size,
		"wire_bytes_so_far", part.WireBytes)

	var c *blob.Cipher
	var sid string
	openSession := func() error {
		body, _ := json.Marshal(sessionRequest{Hash: ref.Hash, MsgID: rec.MsgID})
		rb, err := n.call(ctx, p, http.MethodPost, "/v1/blob/session", body)
		if err != nil {
			return err
		}
		var sr sessionResponse
		if err := json.Unmarshal(rb, &sr); err != nil || sr.Hash != ref.Hash || sr.Size != ref.Size || sr.ChunkSize != blob.ChunkSize {
			return errors.New("bad blob session response")
		}
		key, err := envelope.Open(sr.Wrap, n.keys.Enc)
		if err != nil {
			return fmt.Errorf("unwrap transfer key: %w", err)
		}
		if c, err = blob.NewCipher(key, ref.Hash); err != nil {
			return err
		}
		sid = sr.Session
		part.Sessions++
		return blob.SavePartial(n.dataDir, part)
	}
	if err := openSession(); err != nil {
		return err
	}
	renewed := 0
	for part.Offset < ref.Size {
		began := time.Now()
		before := part.Offset
		body, start, status, err := n.blobGet(ctx, p, ref.Hash, rec.MsgID, sid, part.Offset)
		if status == http.StatusNotFound {
			// A session the sender no longer knows is renewed, a bounded
			// number of times: an expired session is worth one new one, a
			// sender that keeps forgetting is not worth an endless loop.
			renewed++
			if renewed > maxBlobSessionRenewals {
				return fmt.Errorf("the sender forgot the blob session %d times in one attempt", renewed)
			}
			if err := openSession(); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			n.exchangeFailed(rec.From, "blob-get", began, err)
			return err
		}
		if start != part.Offset {
			body.Close()
			return fmt.Errorf("sender started at %d, asked for %d", start, part.Offset)
		}
		ferr := n.commitFrames(body, f, part, c)
		body.Close()
		if ferr != nil {
			n.exchangeFailed(rec.From, "blob-get", began, ferr)
			return ferr
		}
		if part.Offset == before {
			// A clean end of stream that committed nothing: the sender has no
			// more bytes at this offset. Asking again would spin.
			err := fmt.Errorf("the sender ended the response with no progress at offset %d of %d", part.Offset, ref.Size)
			n.exchangeFailed(rec.From, "blob-get", began, err)
			return err
		}
		n.exchangeOK(rec.From, "blob-get")
	}
	f.Close()
	return n.finishBlob(rec.From, rec.MsgID, part, "pull")
}

// semBody releases the outbound session slot when the stream is closed.
type semBody struct {
	io.ReadCloser
	release func()
	once    sync.Once
}

func (b *semBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}

// blobGet opens one ranged GET; it holds an outbound session slot until closed.
func (n *Node) blobGet(ctx context.Context, p *peer, hash, msgID, sid string, off int64) (io.ReadCloser, int64, int, error) {
	rn, ok := n.rosterNode(p.id)
	if !ok || len(rn.Listen) == 0 {
		return nil, 0, 0, errors.New("sender has no listen address")
	}
	select {
	case n.outSem <- struct{}{}:
	case <-ctx.Done():
		return nil, 0, 0, ctx.Err()
	}
	release := func() { <-n.outSem }
	c := n.httpClient(p, rn.TLSSPKI)
	path := "/v1/blob/" + hash
	var lastErr error
	for _, base := range rn.Listen {
		if err := endpointAllowed(base); err != nil {
			lastErr = err
			continue
		}
		u, err := url.Parse(strings.TrimRight(base, "/") + path + "?msg_id=" + url.QueryEscape(msgID))
		if err != nil {
			lastErr = err
			continue
		}
		// The range, the session and the message are signed with the request.
		sel := auth.Selector("session", sid, "msg_id", msgID, "range", fmt.Sprintf("bytes=%d-", off))
		hdr, _ := auth.SignRequestSelector(n.keys, http.MethodGet, path, sel, nil, p.id)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		req.Header.Set(auth.HeaderName, hdr)
		req.Header.Set(headerSession, sid)
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", off))
		resp, err := c.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusPartialContent {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			release()
			return nil, 0, resp.StatusCode, fmt.Errorf("GET %s: HTTP %d: %s", path, resp.StatusCode, bytes.TrimSpace(b))
		}
		start, err := strconv.ParseInt(resp.Header.Get(headerStart), 10, 64)
		if err != nil {
			resp.Body.Close()
			release()
			return nil, 0, resp.StatusCode, errors.New("missing " + headerStart)
		}
		n.dialOK(p)
		return &semBody{ReadCloser: resp.Body, release: release}, start, resp.StatusCode, nil
	}
	release()
	return nil, 0, 0, lastErr
}

// BlobStats is GET /local/v1/blobstats.
type BlobStats struct {
	Served   map[string]int64 `json:"served_wire_bytes"`
	Pushed   map[string]int64 `json:"pushed_wire_bytes"`
	Received map[string]int64 `json:"received_wire_bytes"`
}

func (n *Node) blobStats() BlobStats {
	n.blobs.mu.Lock()
	defer n.blobs.mu.Unlock()
	s := BlobStats{Served: map[string]int64{}, Pushed: map[string]int64{}, Received: map[string]int64{}}
	for k, v := range n.blobs.served {
		s.Served[k] = v
	}
	for k, v := range n.blobs.pushed {
		s.Pushed[k] = v
	}
	for k, v := range n.blobs.received {
		s.Received[k] = v
	}
	return s
}
