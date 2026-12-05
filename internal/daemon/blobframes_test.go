package daemon

// Tests for review finding 2.4: the receiving side of a blob transfer must not
// accept a chunk whose decrypted length is not the length it expects, must
// never move its resume point past the end of the blob or off a chunk
// boundary, and must keep accepting a correctly sealed transfer.
//
// The tests drive commitFrames and finishBlob, the receiver code that both the
// push handler (blobpush.go, handleBlobPut) and the pull loop (blob.go,
// fetchBlob) run on the frame stream, on a real in-process node with its own
// data directory. Frames are written with blob.WriteFrame exactly as a sender
// writes them. A forged frame is sealed with the real transfer key and
// associated data that declares the expected length, while the plaintext
// inside has another length: what a sender holding the session key can do.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/mmini-bot/a2a/internal/blob"
)

// blobRig is one incoming blob on a receiver.
type blobRig struct {
	n       *reachNode
	content []byte
	hash    string
	key     []byte
	c       *blob.Cipher
	part    *blob.Partial
	f       *os.File
}

// threeChunks is the size used throughout: two full chunks and a short last
// one, so there is a first, a middle and a final chunk.
const threeChunks = 2*blob.ChunkSize + 1000

func newBlobRig(t *testing.T, size int) *blobRig {
	t.Helper()
	rs := newRosterSigner(t)
	n := newReachNode(t, "b", rs.pub)
	content := make([]byte, size)
	if _, err := rand.Read(content); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	r := &blobRig{n: n, content: content, hash: "sha256:" + hex.EncodeToString(sum[:]), key: blob.NewKey()}
	var err error
	if r.c, err = blob.NewCipher(r.key, r.hash); err != nil {
		t.Fatal(err)
	}
	if r.part, err = blob.LoadPartial(n.dataDir, r.hash, int64(size), "a", "msg-under-test"); err != nil {
		t.Fatal(err)
	}
	if r.f, err = n.openPartial(r.part); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.f.Close() })
	return r
}

// chunk returns the true plaintext of chunk idx.
func (r *blobRig) chunk(idx int64) []byte {
	start := idx * blob.ChunkSize
	return r.content[start : start+int64(blob.ChunkLen(int64(len(r.content)), idx))]
}

// forge seals plain for chunk idx with the real key, declaring declaredLen in
// the associated data, in the format blob.Cipher uses.
func (r *blobRig) forge(t *testing.T, idx int64, declaredLen int, plain []byte) []byte {
	t.Helper()
	aead, err := chacha20poly1305.New(r.key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(nonce[4:], uint64(idx))
	ad := append([]byte("a2a-blob-v1|"), r.hash...)
	ad = binary.BigEndian.AppendUint64(ad, uint64(idx))
	ad = binary.BigEndian.AppendUint32(ad, uint32(declaredLen))
	return aead.Seal(nil, nonce, plain, ad)
}

// stream builds a frame stream from ciphertexts.
func stream(t *testing.T, cts ...[]byte) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	for _, ct := range cts {
		if _, err := blob.WriteFrame(&buf, ct); err != nil {
			t.Fatal(err)
		}
	}
	return bytes.NewReader(buf.Bytes())
}

// good is the correctly sealed frame for chunk idx.
func (r *blobRig) good(idx int64) []byte { return r.c.SealChunk(idx, r.chunk(idx)) }

// assertRefused checks that commitFrames failed with an error containing want,
// and that nothing moved past the last good chunk boundary: not the in-memory
// resume point, not the saved one, not the bytes on disk, and that no blob was
// installed.
func (r *blobRig) assertRefused(t *testing.T, err error, want string, boundary int64) {
	t.Helper()
	if err == nil {
		t.Errorf("commitFrames accepted the stream (resume point now %d of %d)", r.part.Offset, r.part.Size)
	} else if !strings.Contains(err.Error(), want) {
		t.Errorf("commitFrames failed, but the error does not say %q: %v", want, err)
	}
	if r.part.Offset != boundary {
		t.Errorf("the resume point in memory is %d, want it left at %d", r.part.Offset, boundary)
	}
	saved, lerr := blob.LoadPartial(r.n.dataDir, r.hash, r.part.Size, "a", "msg-under-test")
	if lerr != nil {
		t.Fatal(lerr)
	}
	// An invalid resume point (out of bounds or off a chunk boundary) is now
	// refused by LoadPartial itself, which hands back a fresh state at 0; a
	// valid one must be preserved.
	wantSaved := boundary
	if boundary < 0 || boundary > r.part.Size || boundary%int64(blob.ChunkSize) != 0 {
		wantSaved = 0
	}
	if saved.Offset != wantSaved {
		t.Errorf("the saved resume point is %d, want it left at %d", saved.Offset, wantSaved)
	}
	if st, serr := os.Stat(blob.PartPath(r.n.dataDir, r.hash)); serr == nil && st.Size() > boundary {
		t.Errorf("the partial file holds %d bytes, past the last accepted chunk at %d", st.Size(), boundary)
	}
	if blob.Has(r.n.dataDir, r.hash) {
		t.Errorf("the blob was installed")
	}
}

// The test's forging helper must seal exactly as the real sender does, or the
// forged frames would be refused for the wrong reason and the tests below
// would pass without testing anything.
func TestBlobFrameForgeryHelperMatchesTheRealSealer(t *testing.T) {
	r := newBlobRig(t, threeChunks)
	for _, idx := range []int64{0, 1, 2} {
		p := r.chunk(idx)
		if !bytes.Equal(r.forge(t, idx, len(p), p), r.good(idx)) {
			t.Fatalf("chunk %d: the forged frame differs from SealChunk's", idx)
		}
	}
}

// Case 1: a chunk whose plaintext is shorter than the length it declares.
//
// Expected to fail on the code before the fix: OpenChunk returned the short
// plaintext and commitFrames advanced the resume point by its length, to a
// place off a chunk boundary, and saved it. At index 0 the stream then ended
// "cleanly" with a short partial; in the middle, the next chunk failed
// authentication only because it was now looked for at the wrong index, after
// the bad resume point was already saved.
func TestBlobChunkShorterThanDeclaredIsRefused(t *testing.T) {
	t.Run("one byte short at chunk 0", func(t *testing.T) {
		r := newBlobRig(t, threeChunks)
		short := r.chunk(0)[:blob.ChunkSize-1]
		err := r.n.commitFrames(stream(t, r.forge(t, 0, blob.ChunkSize, short)), r.f, r.part, r.c)
		r.assertRefused(t, err, "plaintext length", 0)
	})
	t.Run("one byte short at a chunk in the middle", func(t *testing.T) {
		r := newBlobRig(t, threeChunks)
		short := r.chunk(1)[:blob.ChunkSize-1]
		err := r.n.commitFrames(stream(t, r.good(0), r.forge(t, 1, blob.ChunkSize, short), r.good(2)), r.f, r.part, r.c)
		r.assertRefused(t, err, "plaintext length", blob.ChunkSize)
	})
}

// Case 2: a chunk whose plaintext is longer than declared, and a resume point
// that would let a chunk run past the end of the blob.
//
// Expected to fail on the code before the fix:
//   - longer, final chunk: the 1500 bytes were written and the resume point
//     moved 500 bytes past the end of the blob; the loop then stopped and
//     commitFrames reported success.
//   - longer, middle chunk: refused only by ReadFrame's frame size limit
//     (blob.go, ReadFrame), with an error about the frame size, not the
//     plaintext length.
//   - resume point off a chunk boundary: the correctly sealed last chunk was
//     written at the wrong place and the resume point went past the end.
func TestBlobChunkLongerThanDeclaredOrPastTheEndIsRefused(t *testing.T) {
	t.Run("longer than declared at the final chunk", func(t *testing.T) {
		r := newBlobRig(t, threeChunks)
		long := append(append([]byte(nil), r.chunk(2)...), make([]byte, 500)...)
		err := r.n.commitFrames(stream(t, r.good(0), r.good(1), r.forge(t, 2, 1000, long)), r.f, r.part, r.c)
		r.assertRefused(t, err, "plaintext length", 2*blob.ChunkSize)
	})
	t.Run("longer than declared at a chunk in the middle", func(t *testing.T) {
		r := newBlobRig(t, threeChunks)
		long := append(append([]byte(nil), r.chunk(1)...), 0)
		err := r.n.commitFrames(stream(t, r.good(0), r.forge(t, 1, blob.ChunkSize, long), r.good(2)), r.f, r.part, r.c)
		if err == nil || !strings.Contains(err.Error(), "plaintext length") && !strings.Contains(err.Error(), "exceeds chunk limit") {
			t.Errorf("an over-long chunk was not refused by its length: %v", err)
		}
		r.assertRefused(t, err, "", blob.ChunkSize)
	})
	t.Run("a resume point that would take a chunk past the end", func(t *testing.T) {
		r := newBlobRig(t, threeChunks)
		// A resume point the old code could leave behind: 10 bytes into the
		// last chunk. The last chunk is 1000 bytes, so from here it would end
		// 10 bytes past the blob.
		bad := int64(2*blob.ChunkSize + 10)
		r.f.Close()
		r.part.Offset = bad
		if err := blob.SavePartial(r.n.dataDir, r.part); err != nil {
			t.Fatal(err)
		}
		var err error
		if r.f, err = r.n.openPartial(r.part); err != nil {
			t.Fatal(err)
		}
		err = r.n.commitFrames(stream(t, r.good(2)), r.f, r.part, r.c)
		r.assertRefused(t, err, "past the end", bad)
	})
	t.Run("a resume point off a chunk boundary", func(t *testing.T) {
		r := newBlobRig(t, threeChunks)
		bad := int64(10)
		r.f.Close()
		r.part.Offset = bad
		if err := blob.SavePartial(r.n.dataDir, r.part); err != nil {
			t.Fatal(err)
		}
		var err error
		if r.f, err = r.n.openPartial(r.part); err != nil {
			t.Fatal(err)
		}
		err = r.n.commitFrames(stream(t, r.good(0)), r.f, r.part, r.c)
		r.assertRefused(t, err, "chunk boundary", bad)
	})
}

// Case 3: the final chunk arrives short, either because its sealed plaintext
// is shorter than the bytes that remain, or because the frame itself is cut
// off on the wire. Either must fail; neither may leave a short blob that is
// later installed.
//
// Expected on the code before the fix:
//   - short plaintext in the final chunk: fails. commitFrames advanced to 999
//     bytes into the last chunk, the stream then ended at a frame boundary and
//     commitFrames returned nil.
//   - frame cut off on the wire: passes already. ReadFrame (blob.go) turns a
//     cut-off frame into io.ErrUnexpectedEOF, which commitFrames returns.
func TestBlobTruncatedFinalChunkIsRefused(t *testing.T) {
	t.Run("final chunk sealed shorter than the bytes that remain", func(t *testing.T) {
		r := newBlobRig(t, threeChunks)
		err := r.n.commitFrames(stream(t, r.good(0), r.good(1), r.forge(t, 2, 1000, r.chunk(2)[:999])), r.f, r.part, r.c)
		r.assertRefused(t, err, "plaintext length", 2*blob.ChunkSize)
	})
	t.Run("final frame cut off on the wire", func(t *testing.T) {
		r := newBlobRig(t, threeChunks)
		full := stream(t, r.good(0), r.good(1), r.good(2))
		cut := make([]byte, full.Len()-10)
		if _, err := full.Read(cut); err != nil {
			t.Fatal(err)
		}
		err := r.n.commitFrames(bytes.NewReader(cut), r.f, r.part, r.c)
		r.assertRefused(t, err, "unexpected EOF", 2*blob.ChunkSize)
	})
}

// Case 4: a correctly sealed multi-chunk transfer still completes, verifies
// and installs, including when it arrives in two sessions.
//
// Expected to PASS on the code before the fix, and must keep passing.
func TestBlobCorrectMultiChunkTransferStillInstalls(t *testing.T) {
	t.Run("in one stream", func(t *testing.T) {
		r := newBlobRig(t, threeChunks)
		if err := r.n.commitFrames(stream(t, r.good(0), r.good(1), r.good(2)), r.f, r.part, r.c); err != nil {
			t.Fatalf("a correct transfer was refused: %v", err)
		}
		r.assertInstalled(t)
	})
	t.Run("resumed after a clean end between frames", func(t *testing.T) {
		r := newBlobRig(t, threeChunks)
		if err := r.n.commitFrames(stream(t, r.good(0)), r.f, r.part, r.c); err != nil {
			t.Fatalf("the first session was refused: %v", err)
		}
		if r.part.Offset != blob.ChunkSize {
			t.Fatalf("after one chunk the resume point is %d, want %d", r.part.Offset, blob.ChunkSize)
		}
		if err := r.n.commitFrames(stream(t, r.good(1), r.good(2)), r.f, r.part, r.c); err != nil {
			t.Fatalf("the resumed session was refused: %v", err)
		}
		r.assertInstalled(t)
	})
}

func (r *blobRig) assertInstalled(t *testing.T) {
	t.Helper()
	if r.part.Offset != r.part.Size {
		t.Fatalf("the transfer ended at %d of %d bytes", r.part.Offset, r.part.Size)
	}
	r.f.Close()
	if err := r.n.finishBlob("a", "msg-under-test", r.part, "test"); err != nil {
		t.Fatalf("finishBlob refused a correct transfer: %v", err)
	}
	got, err := os.ReadFile(blob.Path(r.n.dataDir, r.hash))
	if err != nil || !bytes.Equal(got, r.content) {
		t.Fatalf("the installed blob is missing or differs from what was sent: %v", err)
	}
}
