package delegationexchange

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Section 6.9 default resource limits for the exchange documents.
const (
	// MaxQueryBytes bounds an ordinary capability, status or snapshot query.
	MaxQueryBytes = 16 * 1024
	// MaxResponseBytes bounds an ordinary capability or status response.
	MaxResponseBytes = 64 * 1024
	// MaxIssuanceBytes bounds an issuance document.
	MaxIssuanceBytes = 64 * 1024
	// MaxSnapshotBytes bounds a signed offline snapshot.
	MaxSnapshotBytes = 1 << 20
	// MaxDepth bounds JSON nesting in an exchange document.
	MaxDepth = 12
	// MaxIdentityBytes bounds an identity-like text field (domain, rule id).
	MaxIdentityBytes = 128
)

// checkSize refuses a document larger than limit before it is parsed.
func checkSize(raw []byte, limit int) error {
	if len(raw) > limit {
		return invalidf("document exceeds %d bytes", limit)
	}
	return nil
}

// checkDepth refuses a decoded document nested deeper than MaxDepth.
func checkDepth(x any) error {
	if depthOf(x) > MaxDepth {
		return invalidf("document nesting exceeds %d levels", MaxDepth)
	}
	return nil
}

// depthOf counts the deepest container chain: a scalar is 0, an object or
// array adds one to the deepest member.
func depthOf(x any) int {
	switch v := x.(type) {
	case map[string]any:
		max := 0
		for _, child := range v {
			if d := depthOf(child); d > max {
				max = d
			}
		}
		return max + 1
	case []any:
		max := 0
		for _, child := range v {
			if d := depthOf(child); d > max {
				max = d
			}
		}
		return max + 1
	default:
		return 0
	}
}

// validIdentityText checks the byte limit and rejects whitespace and control characters.
func validIdentityText(s string) bool {
	return s != "" && len(s) <= MaxIdentityBytes && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}
