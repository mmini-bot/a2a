// Package ids makes UUIDv7 message ids, nonces and timestamps.
package ids

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"
)

// TimeFormat is RFC 3339 UTC with milliseconds.
const TimeFormat = "2006-01-02T15:04:05.000Z"

// Now returns the current time formatted with TimeFormat.
func Now() string { return Format(time.Now()) }

// Format formats t with TimeFormat.
func Format(t time.Time) string { return t.UTC().Format(TimeFormat) }

// Parse parses an RFC 3339 time.
func Parse(s string) (time.Time, error) { return time.Parse(time.RFC3339Nano, s) }

// UUIDv7 returns a new RFC 9562 version 7 UUID.
func UUIDv7() string {
	var b [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(time.Now().UnixMilli()))
	copy(b[0:6], ms[2:8])
	if _, err := rand.Read(b[6:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Random returns n random bytes, hex encoded.
func Random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
