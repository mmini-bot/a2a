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

// ValidateUUIDv7 reports whether s is the RFC 9562 version 7 UUID that UUIDv7
// mints: 36 characters in 8-4-4-4-12 form, version nibble 7, and the RFC 9562
// variant bits.
//
// A message id is checked on the receive path rather than trusted, because the
// dedupe table is keyed on (from, msg_id). A peer that invents short ids can
// collide with its own earlier message, and the second one is then swallowed as
// a duplicate instead of being surfaced: the sender sees nothing and the
// receiver never answers.
func ValidateUUIDv7(s string) error {
	if len(s) != 36 {
		return fmt.Errorf("msg_id is %d characters, want a 36-character UUIDv7", len(s))
	}
	for i := 0; i < 36; i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return fmt.Errorf("msg_id is not in 8-4-4-4-12 form")
			}
		default:
			if !isHexDigit(s[i]) {
				return fmt.Errorf("msg_id has a non-hex character at position %d", i+1)
			}
		}
	}
	if s[14] != '7' {
		return fmt.Errorf("msg_id carries version %c, want version 7", s[14])
	}
	switch s[19] {
	case '8', '9', 'a', 'b', 'A', 'B':
	default:
		return fmt.Errorf("msg_id carries variant %c, want the RFC 9562 variant", s[19])
	}
	return nil
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// Random returns n random bytes, hex encoded.
func Random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
