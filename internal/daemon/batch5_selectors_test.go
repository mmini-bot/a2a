package daemon

// Batch 5, item 1 (round two, finding 2): a request signature must cover what
// the server does with the request, not only its method and path. These tests
// capture a signed blob GET and a signed blob PUT, re-point the first at a
// later chunk by editing its Range header and the second at another offset by
// editing its query string, and expect the server to refuse both.
//
// Expected to fail on the code before the fix: the signature covered method
// and path only, and the blob handlers trusted the Range header and the
// offset query, so a captured request acted on whatever selector the attacker
// named.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/blob"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// batch5Cluster builds two listening nodes, a and b, in one roster with each
// other's listen address.
func batch5Cluster(t *testing.T) (*reachNode, *reachNode) {
	t.Helper()
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://"+b.listen),
	}, a, b)
	return a, b
}

// batch5BlobOn puts content into n's blob store and returns its hash and size.
func batch5BlobOn(t *testing.T, n *reachNode, content []byte) (string, int64) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "content.bin")
	if err := os.WriteFile(src, content, 0o600); err != nil {
		t.Fatal(err)
	}
	hash, size, err := blob.Put(n.dataDir, src)
	if err != nil {
		t.Fatal(err)
	}
	return hash, size
}

// batch5Send sends one request from a to b: signedPath is what the signature
// covers, requestURI is what goes on the wire (it may carry a query string).
// sel is the selector string the fixed client puts in the signed material.
func batch5Send(t *testing.T, from, to *reachNode, method, signedPath, requestURI, sel string, hdr map[string]string, signBody, body []byte) *http.Response {
	t.Helper()
	p, ok := from.peer(to.cfg.NodeID)
	if !ok {
		t.Fatalf("%s has no peer %s", from.cfg.NodeID, to.cfg.NodeID)
	}
	rn, ok := from.rosterNode(to.cfg.NodeID)
	if !ok || len(rn.Listen) == 0 {
		t.Fatalf("%s has no listen address for %s", from.cfg.NodeID, to.cfg.NodeID)
	}
	u, err := url.Parse(rn.Listen[0] + requestURI)
	if err != nil {
		t.Fatal(err)
	}
	var h string
	if sel == "" {
		h, _ = auth.SignRequest(from.keys, method, signedPath, signBody, to.cfg.NodeID)
	} else {
		h, _ = auth.SignRequestSelector(from.keys, method, signedPath, sel, signBody, to.cfg.NodeID)
	}
	req, err := http.NewRequest(method, u.String(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(auth.HeaderName, h)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := from.httpClient(p, rn.TLSSPKI).Do(req)
	if err != nil {
		t.Fatalf("%s %s to %s: %v", method, requestURI, to.cfg.NodeID, err)
	}
	return resp
}

// batch5Session opens a pull session on b for msgID and returns the session id.
func batch5Session(t *testing.T, a, b *reachNode, hash, msgID string) string {
	t.Helper()
	body, _ := json.Marshal(sessionRequest{Hash: hash, MsgID: msgID})
	resp := batch5Send(t, a, b, http.MethodPost, "/v1/blob/session", "/v1/blob/session", "", nil, body, body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("opening a blob session: HTTP %d", resp.StatusCode)
	}
	var sr sessionResponse
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		t.Fatal(err)
	}
	return sr.Session
}

// batch5OutRow records on n an unexpired outbox row to peer naming hash.
func batch5OutRow(t *testing.T, n *reachNode, peer, msgID, hash string, size int64, deadline time.Time) {
	t.Helper()
	o := &store.OutRecord{MsgID: msgID, Peer: peer, Kind: envelope.KindFile, CreatedAt: ids.Now(),
		Deadline: deadline, PayloadHash: hash, BlobHashes: []string{hash}, Envelope: fixtureEnvelope(n.cfg.NodeID, peer, msgID, envelope.KindFile)}
	o.SetState(envelope.Queued, "test")
	if err := n.st.PutOut(o); err != nil {
		t.Fatal(err)
	}
}

// batch5InRow records on n an accepted inbox row from peer naming hash, so
// that n will accept a push of it.
func batch5InRow(t *testing.T, n *reachNode, peer, msgID, hash string, size int64) {
	t.Helper()
	r := &store.InRecord{From: peer, MsgID: msgID, Kind: envelope.KindFile, CreatedAt: ids.Now(),
		Deadline: time.Now().Add(time.Hour), Path: "pushed-by-peer", PayloadHash: hash,
		BlobRefs: []envelope.BlobRef{{Hash: hash, Size: size}}, Envelope: fixtureEnvelope(peer, n.cfg.NodeID, msgID, envelope.KindFile)}
	r.SetState(envelope.RxAccepted, "test")
	if err := n.st.WithInbox(func(tx *store.InboxTx) error { return tx.Put(r) }); err != nil {
		t.Fatal(err)
	}
}

// A blob GET signed for offset 0 is re-pointed at chunk 1 by editing the Range
// header; the server must not serve the new range under the old signature.
func TestBlobGetRefusesACapturedRequestRepointedAtAnotherRange(t *testing.T) {
	a, b := batch5Cluster(t)
	content := bytes.Repeat([]byte("x"), blob.ChunkSize+512)
	hash, size := batch5BlobOn(t, b, content)
	msg := "msg-repointed-get"
	batch5OutRow(t, b, "a", msg, hash, size, time.Now().Add(time.Hour))
	sid := batch5Session(t, a, b, hash, msg)

	path := "/v1/blob/" + hash
	uri := path + "?msg_id=" + url.QueryEscape(msg)
	send := func(signed, sent int64) *http.Response {
		sel := "session=" + sid + "|msg_id=" + msg + "|range=bytes=" + strconv.FormatInt(signed, 10) + "-"
		return batch5Send(t, a, b, http.MethodGet, path, uri, sel, map[string]string{
			headerSession: sid, "Range": fmt.Sprintf("bytes=%d-", sent),
		}, nil, nil)
	}
	resp := send(0, 0)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("the untampered request was refused: HTTP %d", resp.StatusCode)
	}
	// The same signature, re-pointed at the second chunk.
	resp = send(0, blob.ChunkSize)
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusPartialContent {
		t.Errorf("a GET signed for range 0 was served range %d after the Range header was edited: HTTP %d",
			blob.ChunkSize, resp.StatusCode)
	}
}

// A blob PUT signed for offset 0 is re-pointed at another offset by editing the
// query string; the server must not act on the edited offset under the old
// signature.
func TestBlobPutRefusesACapturedRequestRepointedAtAnotherOffset(t *testing.T) {
	a, b := batch5Cluster(t)
	content := bytes.Repeat([]byte("y"), blob.ChunkSize+300)
	hash, size := batch5BlobOn(t, b, content)
	msg := "msg-repointed-put"
	batch5InRow(t, a, "b", msg, hash, size)

	rn, _ := b.rosterNode("a")
	encPub, err := identity.ParseEncKey(rn.EncKey)
	if err != nil {
		t.Fatal(err)
	}
	key := blob.NewKey()
	wrap, err := envelope.Seal(key, "application/octet-stream", encPub, identity.Fingerprint(encPub.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(pushRequest{Hash: hash, MsgID: msg, Size: size, Wrap: wrap})
	resp := batch5Send(t, b, a, http.MethodPost, "/v1/blob/push", "/v1/blob/push", "", nil, body, body)
	var pr pushResponse
	err = json.NewDecoder(resp.Body).Decode(&pr)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || err != nil || pr.Session == "" {
		t.Fatalf("opening a push session: HTTP %d %v", resp.StatusCode, err)
	}

	c, err := blob.NewCipher(key, hash)
	if err != nil {
		t.Fatal(err)
	}
	var frames bytes.Buffer
	if _, err := blob.WriteFrame(&frames, c.SealChunk(0, content[:blob.ChunkSize])); err != nil {
		t.Fatal(err)
	}
	path := "/v1/blob/" + hash
	put := func(signed, sent int64) *http.Response {
		uri := path + "?offset=" + strconv.FormatInt(sent, 10)
		sel := "session=" + pr.Session + "|offset=" + strconv.FormatInt(signed, 10)
		return batch5Send(t, b, a, http.MethodPut, path, uri, sel, map[string]string{
			headerSession: pr.Session, "Content-Type": "application/octet-stream",
		}, nil, frames.Bytes())
	}
	resp = put(0, 0)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the untampered PUT was refused: HTTP %d", resp.StatusCode)
	}
	// The same signature, re-pointed at the second chunk boundary.
	resp = put(0, blob.ChunkSize)
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Errorf("a PUT signed for offset 0 was acted on at offset %d after the query was edited: HTTP %d",
			blob.ChunkSize, resp.StatusCode)
	}
}
