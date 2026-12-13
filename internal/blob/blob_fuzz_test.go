package blob

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"testing"
)

func FuzzChunkRoundTrip(f *testing.F) {
	f.Add([]byte{}, []byte{}, int64(0), uint8(0))
	f.Add([]byte("A"), []byte("session-key-material"), int64(0), uint8(0))
	f.Add([]byte("archive block\n"), []byte("archive transfer"), int64(0), uint8(1))
	f.Add([]byte("column,value\n"), []byte("export transfer"), int64(1), uint8(2))
	f.Add([]byte("attachment block\n"), []byte("attachment transfer"), int64(2), uint8(3))

	f.Fuzz(func(t *testing.T, plain, keyMaterial []byte, index int64, boundary uint8) {
		plain = blobFuzzPayload(plain, boundary)
		key := blobFuzzKey(keyMaterial)
		c, err := NewCipher(key[:], HashBytes(plain))
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.OpenChunk(index, len(plain), c.SealChunk(index, plain))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("round trip changed plaintext of %d bytes", len(plain))
		}
	})
}

func FuzzChunkAuth(f *testing.F) {
	f.Add([]byte{}, []byte("empty chunk transfer"), int64(0), uint8(0), uint32(0), uint8(0))
	f.Add([]byte("invoice.pdf"), []byte("invoice transfer"), int64(0), uint8(0), uint32(5), uint8(7))
	f.Add([]byte("archive block\n"), []byte("archive transfer"), int64(3), uint8(2), uint32(ChunkSize-1), uint8(4))

	f.Fuzz(func(t *testing.T, plain, keyMaterial []byte, index int64, boundary uint8, offset uint32, bit uint8) {
		plain = blobFuzzPayload(plain, boundary)
		key := blobFuzzKey(keyMaterial)
		hash := HashBytes(plain)
		c, err := NewCipher(key[:], hash)
		if err != nil {
			t.Fatal(err)
		}
		sealed := c.SealChunk(index, plain)
		tagLen := len(sealed) - len(plain)
		if tagLen != 16 {
			t.Fatalf("got tag length %d, want 16", tagLen)
		}

		reject := func(which string, opener *Cipher, length int) {
			t.Helper()
			got, err := opener.OpenChunk(index, length, sealed)
			if err == nil || got != nil {
				t.Fatalf("%s mutation returned %d plaintext bytes, error = %v", which, len(got), err)
			}
		}

		mask := byte(1 << (bit % 8))
		if len(plain) > 0 {
			i := int(offset % uint32(len(plain)))
			sealed[i] ^= mask
			reject("ciphertext", c, len(plain))
			sealed[i] ^= mask
		}
		i := len(plain) + int(offset%uint32(tagLen))
		sealed[i] ^= mask
		reject("tag", c, len(plain))
		sealed[i] ^= mask

		// The blob hash is associated data. Keep the key and nonce fixed.
		changedHash := []byte(hash)
		i = len("sha256:") + int(offset%64)
		changedHash[i] = '0'
		if changedHash[i] == hash[i] {
			changedHash[i] = '1'
		}
		other, err := NewCipher(key[:], string(changedHash))
		if err != nil {
			t.Fatal(err)
		}
		reject("associated blob hash", other, len(plain))
		reject("associated plaintext length", c, len(plain)^int(mask))
	})
}

func FuzzChunkSequence(f *testing.F) {
	f.Add(uint8(0), uint32(0))             // Valid two-frame transfer.
	f.Add(uint8(1), uint32(0))             // Missing final frame.
	f.Add(uint8(2), uint32(ChunkSize+20))  // Truncated at the second frame's header.
	f.Add(uint8(3), uint32(0))             // Reordered frames.
	f.Add(uint8(4), uint32(0))             // Duplicated first frame.
	f.Add(uint8(5), uint32(0))             // Extra frame after the declared end.

	first := blobFuzzPayload([]byte("timestamp,sensor,value\n"), 2)
	last := []byte("2026-12-13T12:00:00Z,17,21.4\n")
	wantHash, wantSize, err := HashReader(io.MultiReader(bytes.NewReader(first), bytes.NewReader(last)))
	if err != nil {
		f.Fatal(err)
	}
	key := sha256.Sum256([]byte("sensor export transfer"))
	c, err := NewCipher(key[:], wantHash)
	if err != nil {
		f.Fatal(err)
	}

	var frames [2][]byte
	for i, plain := range [][]byte{first, last} {
		var frame bytes.Buffer
		if _, err := WriteFrame(&frame, c.SealChunk(int64(i), plain)); err != nil {
			f.Fatal(err)
		}
		frames[i] = frame.Bytes()
	}
	wireSize := len(frames[0]) + len(frames[1])

	f.Fuzz(func(t *testing.T, mutation uint8, cut uint32) {
		parts := [][]byte{frames[0], frames[1]}
		mode := mutation % 6
		switch mode {
		case 1:
			parts = parts[:1]
		case 2:
			end := int(cut % uint32(wireSize))
			if end <= len(frames[0]) {
				parts = [][]byte{frames[0][:end]}
			} else {
				parts[1] = frames[1][:end-len(frames[0])]
			}
		case 3:
			parts[0], parts[1] = parts[1], parts[0]
		case 4:
			parts[1] = parts[0]
		case 5:
			parts = append(parts, frames[1])
		}

		readers := make([]io.Reader, 0, len(parts))
		for _, part := range parts {
			readers = append(readers, bytes.NewReader(part))
		}
		gotHash, gotSize, err := blobFuzzAssemble(io.MultiReader(readers...), c, wantHash, wantSize)
		if mode != 0 {
			if err == nil {
				t.Fatalf("accepted malformed sequence mode %d, cut %d, size %d, hash %s", mode, cut, gotSize, gotHash)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if gotSize != wantSize || gotHash != wantHash {
			t.Fatalf("assembled %d bytes with hash %s, want %d bytes with hash %s", gotSize, gotHash, wantSize, wantHash)
		}
	})
}

func blobFuzzKey(material []byte) [32]byte {
	if len(material) > 4096 {
		material = material[:4096]
	}
	return sha256.Sum256(material)
}

// Compact seeds exercise chunk boundaries without megabyte-sized corpus entries.
func blobFuzzPayload(pattern []byte, boundary uint8) []byte {
	switch boundary {
	case 1, 2, 3:
		if len(pattern) == 0 {
			pattern = []byte{0}
		}
		payload := make([]byte, ChunkSize+int(boundary)-2)
		for n := copy(payload, pattern); n < len(payload); {
			n += copy(payload[n:], payload[:n])
		}
		return payload
	default:
		if len(pattern) > 4096 {
			return pattern[:4096]
		}
		return pattern
	}
}

// blobFuzzAssemble exercises framed reception in memory. Finish requires an
// on-disk partial file.
func blobFuzzAssemble(r io.Reader, c *Cipher, wantHash string, wantSize int64) (string, int64, error) {
	h := sha256.New()
	var size int64
	for index := int64(0); size < wantSize; index++ {
		frame, err := ReadFrame(r)
		if err != nil {
			return "", 0, err
		}
		plain, err := c.OpenChunk(index, ChunkLen(wantSize, index), frame)
		if err != nil {
			return "", 0, err
		}
		_, _ = h.Write(plain)
		size += int64(len(plain))
	}
	if _, err := ReadFrame(r); err != io.EOF {
		return "", 0, errBlobFuzzTrailingData
	}
	gotHash := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if size != wantSize || gotHash != wantHash {
		return gotHash, size, ErrHashMismatch
	}
	return gotHash, size, nil
}

const errBlobFuzzTrailingData = blobFuzzError("trailing frame data")

type blobFuzzError string

func (err blobFuzzError) Error() string { return string(err) }
