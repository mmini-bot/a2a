// Package blob is the content-addressed blob store and the chunk format of a
// blob transfer (SPEC 6). Local disk only. Everything streams: no blob is
// ever held in memory whole.
//
// Store:   blobs/sha256/<2 hex>/<64 hex>   verified, immutable
// Partial: blobs/partial/<64 hex>.part      plaintext received so far
//
//	blobs/partial/<64 hex>.part.json committed offset (resume point)
//
// Transfer encryption: a random 32-byte key per transfer session, wrapped to
// the receiver's X25519 key at session start. The stream is a sequence of
// frames, one per 1 MiB chunk: 4-byte big-endian length, then the
// ChaCha20-Poly1305 ciphertext of the chunk. The nonce is the chunk index and
// the additional data binds the blob hash, chunk index and plaintext length,
// so a chunk cannot be altered, reordered or moved to another blob.
package blob

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
)

// ChunkSize is the authenticated transfer chunk size.
const ChunkSize = 1 << 20

// MaxSize is the per-blob maximum (DESIGN-v2 9.1 policy default, 2 GiB).
const MaxSize = 2 << 30

var hashRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ValidHash reports whether h is "sha256:<64 lowercase hex>".
func ValidHash(h string) bool { return hashRe.MatchString(h) }

// Hex returns the hex part of a "sha256:" hash.
func Hex(h string) string { return strings.TrimPrefix(h, "sha256:") }

// Path is where a verified blob lives.
func Path(dataDir, hash string) string {
	x := Hex(hash)
	return filepath.Join(dataDir, "blobs", "sha256", x[:2], x)
}

// Has reports whether a verified blob is stored.
func Has(dataDir, hash string) bool {
	_, err := os.Stat(Path(dataDir, hash))
	return err == nil
}

// HashFile streams a file through SHA-256.
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	return HashReader(f)
}

// HashReader streams r through SHA-256. The caller keeps ownership of r.
func HashReader(r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return "", 0, err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), n, nil
}

// HashBytes returns the store hash of data.
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Put copies a local file into the store, hashing as it streams, and returns
// its hash and size. Storing the same content twice is a no-op.
func Put(dataDir, src string) (string, int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	return PutReader(dataDir, in)
}

// PutBytes stores data. The daemon uses this for attach_data, which it holds
// in memory already: no path is opened, so there is no name to swap between a
// check and a read.
func PutBytes(dataDir string, data []byte) (string, int64, error) {
	return PutReader(dataDir, bytes.NewReader(data))
}

// PutReader streams r into the store. It writes a temp file in the store's own
// directory, fsyncs it, hashes as it goes and renames it into place; the
// caller's reader is never re-opened.
func PutReader(dataDir string, r io.Reader) (string, int64, error) {
	tmpDir := filepath.Join(dataDir, "blobs", "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(tmpDir, "put-*")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, MaxSize+1))
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	if n == 0 || n > MaxSize {
		return "", 0, fmt.Errorf("blob size %d outside 1..%d", n, int64(MaxSize))
	}
	hash := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if Has(dataDir, hash) {
		return hash, n, nil
	}
	return hash, n, install(dataDir, hash, tmp.Name())
}

func install(dataDir, hash, from string) error {
	dst := Path(dataDir, hash)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(from, 0o400); err != nil {
		return err
	}
	return os.Rename(from, dst)
}

// CopyOut streams a verified blob to dest.
func CopyOut(dataDir, hash, dest string) (int64, error) {
	in, err := os.Open(Path(dataDir, hash))
	if err != nil {
		return 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return n, err
}

// Partial is the persisted resume state of one incoming blob.
type Partial struct {
	Hash      string `json:"hash"`
	Size      int64  `json:"size"`
	ChunkSize int    `json:"chunk_size"`
	From      string `json:"from"`
	MsgID     string `json:"msg_id"`
	// Offset is committed: every byte before it is on disk and synced.
	Offset int64 `json:"offset"`
	// WireBytes counts frame bytes (length prefix + ciphertext) of committed
	// chunks, summed over every daemon incarnation that worked on it.
	WireBytes int64  `json:"wire_bytes"`
	Sessions  int    `json:"sessions"`
	Updated   string `json:"updated"`
	// CommittedAt is when a chunk was last committed; opening a session does
	// not change it, so it measures real progress only.
	CommittedAt string `json:"committed_at,omitempty"`
}

func partialBase(dataDir, hash string) string {
	return filepath.Join(dataDir, "blobs", "partial", Hex(hash))
}

// PartPath is the plaintext-so-far file.
func PartPath(dataDir, hash string) string { return partialBase(dataDir, hash) + ".part" }

// PartJSONPath is the resume-state file.
func PartJSONPath(dataDir, hash string) string { return partialBase(dataDir, hash) + ".part.json" }

// LoadPartial returns the resume state, or a fresh one at offset 0. A sidecar
// belongs to one sender and one message: if it names a different sender or
// message, or its offset is outside the blob or off a chunk boundary, it is
// refused (a fresh state is returned, so the caller starts from zero and the
// file is truncated) rather than resumed. Two senders of the same hash must
// never share a mixed partial.
func LoadPartial(dataDir, hash string, size int64, from, msgID string) (*Partial, error) {
	fresh := &Partial{Hash: hash, Size: size, ChunkSize: ChunkSize, From: from, MsgID: msgID}
	var p Partial
	err := fsutil.ReadJSON(PartJSONPath(dataDir, hash), &p)
	if errors.Is(err, os.ErrNotExist) {
		return fresh, nil
	}
	if err != nil {
		// An unreadable sidecar is not trusted: start over from zero.
		return fresh, nil
	}
	if p.Hash != hash || p.Size != size || p.ChunkSize != ChunkSize ||
		p.From != from || p.MsgID != msgID {
		return fresh, nil
	}
	if p.Offset < 0 || p.Offset > size || p.Offset%int64(ChunkSize) != 0 {
		return fresh, nil
	}
	return &p, nil
}

// SavePartial commits the resume state atomically.
func SavePartial(dataDir string, p *Partial) error {
	p.Updated = ids.Now()
	_, err := fsutil.WriteJSONAtomic(PartJSONPath(dataDir, p.Hash), p, 0o600)
	return err
}

// DropPartial removes a partial transfer.
func DropPartial(dataDir, hash string) {
	os.Remove(PartPath(dataDir, hash))
	os.Remove(PartJSONPath(dataDir, hash))
}

// ErrHashMismatch means the assembled content does not hash to the reference.
var ErrHashMismatch = errors.New("blob hash mismatch")

// Finish verifies the partial file's SHA-256 (streaming) and size, and moves
// it into the store. On mismatch the partial is deleted and the error names
// both hashes.
func Finish(dataDir, hash string, size int64) error {
	got, n, err := HashFile(PartPath(dataDir, hash))
	if err != nil {
		return err
	}
	if got != hash || n != size {
		DropPartial(dataDir, hash)
		return fmt.Errorf("%w: got %s (%d bytes), want %s (%d bytes)", ErrHashMismatch, got, n, hash, size)
	}
	if err := install(dataDir, hash, PartPath(dataDir, hash)); err != nil {
		return err
	}
	os.Remove(PartJSONPath(dataDir, hash))
	return nil
}

// NewKey returns a random per-transfer key.
func NewKey() []byte {
	k := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}

// Cipher is the per-transfer chunk AEAD for one blob.
type Cipher struct {
	hash string
	aead interface {
		Seal(dst, nonce, plaintext, ad []byte) []byte
		Open(dst, nonce, ciphertext, ad []byte) ([]byte, error)
	}
}

// NewCipher binds a transfer key to a blob hash.
func NewCipher(key []byte, hash string) (*Cipher, error) {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return &Cipher{hash: hash, aead: a}, nil
}

func (c *Cipher) nonceAD(idx int64, plainLen int) ([]byte, []byte) {
	nonce := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(nonce[4:], uint64(idx))
	ad := make([]byte, 0, 96)
	ad = append(ad, "a2a-blob-v1|"...)
	ad = append(ad, c.hash...)
	ad = binary.BigEndian.AppendUint64(ad, uint64(idx))
	ad = binary.BigEndian.AppendUint32(ad, uint32(plainLen))
	return nonce, ad
}

// SealChunk encrypts chunk idx.
func (c *Cipher) SealChunk(idx int64, plain []byte) []byte {
	nonce, ad := c.nonceAD(idx, len(plain))
	return c.aead.Seal(nil, nonce, plain, ad)
}

// SealChunkWithDeclaredLength seals plain under chunk idx's nonce and an
// associated data that declares declaredLen, whether or not that is the length
// of plain. It exists only so a test can put on the wire exactly the frame a
// sender holding the transfer key would send if it declared one length and
// sealed another; a receiver must refuse it unless len(plain) == declaredLen.
// No production path calls it.
func (c *Cipher) SealChunkWithDeclaredLength(idx int64, declaredLen int, plain []byte) []byte {
	nonce, ad := c.nonceAD(idx, declaredLen)
	return c.aead.Seal(nil, nonce, plain, ad)
}

// OpenChunk decrypts and authenticates chunk idx of expected plaintext length.
// The associated data only proves which length the sender declared, not how
// many bytes it sealed, so the length of the plaintext is checked here too: a
// chunk of any other length is refused.
func (c *Cipher) OpenChunk(idx int64, plainLen int, ct []byte) ([]byte, error) {
	nonce, ad := c.nonceAD(idx, plainLen)
	p, err := c.aead.Open(nil, nonce, ct, ad)
	if err != nil {
		return nil, fmt.Errorf("chunk %d failed authentication", idx)
	}
	if len(p) != plainLen {
		return nil, fmt.Errorf("chunk %d: plaintext length %d does not match the expected length %d", idx, len(p), plainLen)
	}
	return p, nil
}

// ChunkLen is the plaintext length of chunk idx of a blob of size.
func ChunkLen(size, idx int64) int {
	rem := size - idx*ChunkSize
	if rem > ChunkSize {
		return ChunkSize
	}
	return int(rem)
}

// WriteFrame writes one length-prefixed ciphertext frame.
func WriteFrame(w io.Writer, ct []byte) (int, error) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(ct)))
	if _, err := w.Write(hdr[:]); err != nil {
		return 0, err
	}
	n, err := w.Write(ct)
	return 4 + n, err
}

// maxStalledReads bounds how many times a frame read may return (0, nil)
// before it is treated as stalled. io.ReadFull would loop forever on such a
// reader; a frame must make progress or fail.
const maxStalledReads = 100

// readFullBounded fills buf, failing with a stall error if the reader keeps
// returning (0, nil). A clean EOF before any byte is io.EOF; a short read after
// some bytes is io.ErrUnexpectedEOF, as io.ReadFull reports.
func readFullBounded(r io.Reader, buf []byte) error {
	n, stalls := 0, 0
	for n < len(buf) {
		nn, err := r.Read(buf[n:])
		if nn > 0 {
			n += nn
			stalls = 0
		} else if err == nil {
			stalls++
			if stalls >= maxStalledReads {
				return fmt.Errorf("frame reader stalled: no progress for %d reads at byte %d of %d", stalls, n, len(buf))
			}
		}
		if err != nil {
			if n == 0 {
				return err
			}
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// ReadFrame reads one frame; io.EOF at a clean frame boundary.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if err := readFullBounded(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > ChunkSize+chacha20poly1305.Overhead {
		return nil, fmt.Errorf("frame of %d bytes exceeds chunk limit", n)
	}
	ct := make([]byte, n)
	if err := readFullBounded(r, ct); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return ct, nil
}
