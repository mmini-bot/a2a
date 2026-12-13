package ids

import (
	"strings"
	"testing"
)

// The ids this package mints must always pass its own check: a validator that
// rejects its own output would turn every send into a failed receive, and the
// bug would only show up on the wire.
func TestUUIDv7PassesItsOwnValidation(t *testing.T) {
	for i := 0; i < 500; i++ {
		id := UUIDv7()
		if err := ValidateUUIDv7(id); err != nil {
			t.Fatalf("UUIDv7() produced %q, which its own validator refuses: %v", id, err)
		}
	}
}

func TestValidateUUIDv7Refuses(t *testing.T) {
	cases := []struct {
		name string
		id   string
		want string
	}{
		{"empty", "", "36-character"},
		{"a short hand-written id", "m-1", "36-character"},
		{"a short hand-written id with the right prefix", "m-0001", "36-character"},
		{"one character too long", "0192f1a0-0001-7000-8000-0000000000001", "36-character"},
		{"no hyphens", "0192f1a00001700080000000000000000", "36-character"},
		{"a hyphen replaced by a hex digit", "0192f1a0-000117000-8000-000000000001", "8-4-4-4-12"},
		{"a non-hex character", "0192f1a0-0001-7000-8000-00000000000z", "non-hex"},
		{"version 4", "0192f1a0-0001-4000-8000-000000000001", "version 4"},
		{"version 0", "0192f1a0-0001-0000-8000-000000000001", "version 0"},
		{"a nil UUID", "00000000-0000-0000-0000-000000000000", "version 0"},
		{"the wrong variant", "0192f1a0-0001-7000-c000-000000000001", "variant c"},
		{"the all-zero variant", "0192f1a0-0001-7000-0000-000000000001", "variant 0"},
	}
	for _, c := range cases {
		err := ValidateUUIDv7(c.id)
		if err == nil {
			t.Errorf("%s: %q was accepted", c.name, c.id)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q -> %v, want an error mentioning %q", c.name, c.id, err, c.want)
		}
	}
}

// Both RFC 9562 variants that a version 7 UUID may carry are accepted, and the
// check is case-insensitive on hex, since a peer may upper-case what it sends.
func TestValidateUUIDv7AcceptsCaseAndBothVariants(t *testing.T) {
	ok := []string{
		"0192f1a0-0001-7000-8000-000000000001",
		"0192f1a0-0001-7000-9000-000000000001",
		"0192f1a0-0001-7000-a000-000000000001",
		"0192f1a0-0001-7000-b000-000000000001",
		"0192F1A0-0001-7000-8000-000000000001",
		"0192f1a0-0001-7000-8000-00000000000A",
	}
	for _, id := range ok {
		if err := ValidateUUIDv7(id); err != nil {
			t.Errorf("%q was refused: %v", id, err)
		}
	}
}
