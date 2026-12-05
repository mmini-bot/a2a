package daemon

// Batch 5, item 2 (round one 14, 15, 16, round two 4): the blob transfer must
// not run forever, must keep re-checking that the peer is still allowed to
// have the bytes, must not let a session opened for one message carry another,
// must not call a blob available on the strength of the local file's name
// alone, and must not loop on a clean end of stream that moved nothing.
//
// Each test below is written to fail on the code before its fix.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/blob"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// recordWriter is a ResponseWriter the handler can write a stream to, with the
// two optional interfaces ResponseController looks for.
type recordWriter struct {
	hdr       http.Header
	code      int
	buf       bytes.Buffer
	deadlines []time.Time
}

func newRecordWriter() *recordWriter { return &recordWriter{hdr: http.Header{}} }

func (w *recordWriter) Header() http.Header         { return w.hdr }
func (w *recordWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *recordWriter) WriteHeader(c int)           { w.code = c }
func (w *recordWriter) Flush()                      {}
func (w *recordWriter) SetWriteDeadline(t time.Time) error {
	w.deadlines = append(w.deadlines, t)
	return nil
}

// blockingWriter stops the first Write until release is closed, so a test can
// change the world while the handler is between two chunks.
type blockingWriter struct {
	*recordWriter
	once    sync.Once
	started chan struct{}
	release chan struct{}
}

func newBlockingWriter() *blockingWriter {
	return &blockingWriter{recordWriter: newRecordWriter(), started: make(chan struct{}), release: make(chan struct{})}
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.started); <-w.release })
	return w.recordWriter.Write(p)
}

// batch5GetRequest builds a correctly signed GET for the handler, as the fixed
// client sends it.
func batch5GetRequest(t *testing.T, from, to *reachNode, hash, msgID, sid string, start int64) *http.Request {
	t.Helper()
	path := "/v1/blob/" + hash
	req := httptest.NewRequest(http.MethodGet, path+"?msg_id="+msgID, nil)
	sel := auth.Selector("session", sid, "msg_id", msgID, "range", fmt.Sprintf("bytes=%d-", start))
	h, _ := auth.SignRequestSelector(from.keys, http.MethodGet, path, sel, nil, to.cfg.NodeID)
	req.Header.Set(auth.HeaderName, h)
	req.Header.Set(headerSession, sid)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-", start))
	req.SetPathValue("hash", hash)
	return req
}

// A GET response must carry a write deadline, so a peer that stops reading
// cannot hold the handler for ever.
//
// Expected to fail on the code before the fix: the handler streamed without
// ever setting a write deadline.
func TestBlobGetSetsAWriteDeadlineBeforeStreaming(t *testing.T) {
	a, b := batch5Cluster(t)
	content := bytes.Repeat([]byte("d"), blob.ChunkSize+200)
	hash, size := batch5BlobOn(t, b, content)
	msg := "msg-deadline"
	batch5OutRow(t, b, "a", msg, hash, size, time.Now().Add(time.Hour))
	sid := batch5Session(t, a, b, hash, msg)

	w := newRecordWriter()
	b.handleBlobGet(w, batch5GetRequest(t, a, b, hash, msg, sid, 0), "a", nil, nil)
	if w.code != http.StatusPartialContent {
		t.Fatalf("the GET was answered %d", w.code)
	}
	if len(w.deadlines) == 0 {
		t.Errorf("the blob stream was written with no write deadline set")
	}
}

// Authorization is re-checked while the bytes move: a message whose deadline
// passes (or whose node is revoked) mid-stream stops being served.
//
// Expected to fail on the code before the fix: the grant was checked once, at
// admission.
func TestBlobGetStopsWhenTheMessageIsRevokedMidStream(t *testing.T) {
	a, b := batch5Cluster(t)
	content := bytes.Repeat([]byte("r"), 2*blob.ChunkSize+100)
	hash, size := batch5BlobOn(t, b, content)
	msg := "msg-revoked-midstream"
	batch5OutRow(t, b, "a", msg, hash, size, time.Now().Add(time.Hour))
	sid := batch5Session(t, a, b, hash, msg)

	w := newBlockingWriter()
	done := make(chan struct{})
	go func() {
		b.handleBlobGet(w, batch5GetRequest(t, a, b, hash, msg, sid, 0), "a", nil, nil)
		close(done)
	}()
	<-w.started
	// Hold the first chunk long enough that the handler's next authorization
	// re-check (at most once a second) sees the change.
	time.Sleep(1200 * time.Millisecond)
	// The grant is withdrawn while the first chunk is in flight.
	if err := b.st.UpdateOut(msg, func(o *store.OutRecord) error {
		o.Deadline = time.Now().Add(-time.Minute)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	close(w.release)
	<-done

	var full bytes.Buffer
	// One full stream is every chunk plus a 4-byte length per chunk; the
	// revoked response must be shorter than that.
	for idx := int64(0); idx*blob.ChunkSize < size; idx++ {
		full.Write(make([]byte, 4+blob.ChunkLen(size, idx)+16))
	}
	if w.buf.Len() >= full.Len() && size > blob.ChunkSize {
		t.Errorf("the whole blob was served (%d bytes) after the message was revoked mid-stream", w.buf.Len())
	}
	if w.buf.Len() == 0 {
		t.Errorf("nothing was served before the revocation; the test did not exercise a mid-stream stop")
	}
}

// A pull session is tied to the message it was opened for: a second message
// with the same hash cannot ride it after the first one is gone.
//
// Expected to fail on the code before the fix: the session was keyed by peer
// and hash, and the GET was authorized against any message that names the hash.
func TestBlobGetSessionCannotBeRiddenByAnotherMessage(t *testing.T) {
	a, b := batch5Cluster(t)
	content := bytes.Repeat([]byte("s"), blob.ChunkSize+50)
	hash, size := batch5BlobOn(t, b, content)
	first, second := "msg-session-first", "msg-session-second"
	batch5OutRow(t, b, "a", first, hash, size, time.Now().Add(time.Hour))
	sid := batch5Session(t, a, b, hash, first)
	batch5OutRow(t, b, "a", second, hash, size, time.Now().Add(time.Hour))
	// The first message expires; the second, same hash, is still live.
	if err := b.st.UpdateOut(first, func(o *store.OutRecord) error {
		o.Deadline = time.Now().Add(-time.Minute)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	w := newRecordWriter()
	b.handleBlobGet(w, batch5GetRequest(t, a, b, hash, second, sid, 0), "a", nil, nil)
	if w.code == http.StatusPartialContent {
		t.Errorf("a session opened for %s served %s (HTTP %d) after the first message expired", first, second, w.code)
	}
}

// A message becomes AVAILABLE only when the stored blob is the size the signed
// envelope declares.
//
// Expected to fail on the code before the fix: markAvailable trusted blob.Has
// (the file's name) and never compared its size with the reference.
func TestMarkAvailableRefusesABlobOfTheWrongSize(t *testing.T) {
	rs := newRosterSigner(t)
	n := newReachNode(t, "a", rs.pub)
	hash := "sha256:" + strings.Repeat("ab", 32)
	msg := "msg-wrong-size"
	batch5InRow(t, n, "b", msg, hash, 1000)
	// A file is in the verified store under the right name but with another
	// size.
	p := blob.Path(n.dataDir, hash)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, bytes.Repeat([]byte("z"), 1001), 0o600); err != nil {
		t.Fatal(err)
	}
	n.markAvailable("b", msg)
	rec := findIn(t, n, "b", msg)
	if rec.State == envelope.RxAvailable {
		t.Errorf("a 1001-byte blob named for a 1000-byte reference was accepted as AVAILABLE")
	}
	if rec.BlobError == "" {
		t.Errorf("the size mismatch was not reported on the row")
	}
}

func findIn(t *testing.T, n *reachNode, from, id string) *store.InRecord {
	t.Helper()
	rows := n.st.ListIn(func(r *store.InRecord) bool { return r.From == from && r.MsgID == id })
	if len(rows) != 1 {
		t.Fatalf("want one inbox row, found %d", len(rows))
	}
	return rows[0]
}

// batch5EmptySender answers every GET with 206 and an empty body, at the offset
// asked for: a peer that ends the stream cleanly without moving a byte.
func batch5EmptySender(t *testing.T, a, b *reachNode, hash string, size int64) *httptest.Server {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/blob/session" {
			f, err := auth.Parse(r.Header.Get(auth.HeaderName))
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			rn, _ := b.rosterNode("a")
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
			rb, _ := json.Marshal(sessionResponse{Session: "sid-empty", Hash: hash, Size: size,
				ChunkSize: blob.ChunkSize, Wrap: wrap})
			w.Header().Set(auth.HeaderName, auth.SignResponse(b.keys, http.MethodPost, "/v1/blob/session", rb, "a", f.Nonce))
			w.Write(rb)
			return
		}
		start := int64(0)
		if spec, ok := strings.CutPrefix(r.Header.Get("Range"), "bytes="); ok {
			s, _, _ := strings.Cut(spec, "-")
			start, _ = strconv.ParseInt(s, 10, 64)
		}
		w.Header().Set(headerStart, strconv.FormatInt(start, 10))
		w.WriteHeader(http.StatusPartialContent)
	})
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{b.keys.TLS}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// A clean end of stream that moved no bytes is a failed attempt, not a reason
// to ask again for ever.
//
// Expected to fail on the code before the fix: commitFrames returned nil at
// EOF and the loop asked again, so the transfer only ended when its context
// did.
func TestBlobFetchCleanEOFWithoutProgressEndsTheAttempt(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNodeWith(t, "b", rs.pub, false)
	content := bytes.Repeat([]byte("e"), blob.ChunkSize+10)
	sum, size := batch5BlobOn(t, b, content)
	srv := batch5EmptySender(t, a, b, sum, size)
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, srv.URL),
	}, a, b)

	msg := "msg-empty-stream"
	batch5InRow(t, a, "b", msg, sum, size)
	rec := findIn(t, a, "b", msg)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	began := time.Now()
	err := a.fetchBlob(ctx, rec, rec.BlobRefs[0])
	took := time.Since(began)
	if err == nil {
		t.Fatalf("a transfer that made no progress was reported as complete")
	}
	if !strings.Contains(err.Error(), "no progress") {
		t.Errorf("the attempt ended with %v after %s; want a no-progress error", err, took.Round(time.Millisecond))
	}
	if took > time.Second {
		t.Errorf("the attempt took %s; a zero-progress stream must end it at once", took.Round(time.Millisecond))
	}
}
