package jcs

// Tests for review finding 2.1: the canonicaliser must refuse every input for
// which two different documents could produce the same canonical bytes, or
// one document could be read two ways. Each refusal goes through Transform,
// the function every signer and verifier uses.

import (
	"strings"
	"testing"
)

func mustReject(t *testing.T, name, in, wantInError string) {
	t.Helper()
	got, err := Transform([]byte(in))
	if err == nil {
		t.Errorf("%s: %q was accepted and canonicalised to %q; it must be refused", name, in, got)
		return
	}
	if !strings.Contains(err.Error(), wantInError) {
		t.Errorf("%s: refused, but the error does not say %q: %v", name, wantInError, err)
	}
	if len(in) > 40 && strings.Contains(err.Error(), in) {
		t.Errorf("%s: the error repeats the whole document: %v", name, err)
	}
}

func mustCanonicalise(t *testing.T, name, in, want string) {
	t.Helper()
	got, err := Transform([]byte(in))
	if err != nil {
		t.Errorf("%s: %q was refused: %v", name, in, err)
		return
	}
	if string(got) != want {
		t.Errorf("%s: Transform(%q) = %q, want %q", name, in, got, want)
	}
}

// Exactly one JSON value, then nothing but white space.
//
// Expected to fail on the code before the fix: Decode asked dec.More() whether
// anything followed, which is a question about the inside of an array or
// object; at the top level it misses a trailing ] or } completely.
func TestTransformRefusesAnythingAfterTheValue(t *testing.T) {
	mustReject(t, "two objects", `{}{}`, "after the JSON value")
	mustReject(t, "two objects with space between", `{"a":1} {"a":2}`, "after the JSON value")
	mustReject(t, "two numbers", `1 2`, "after the JSON value")
	mustReject(t, "object then garbage", `{}x`, "after the JSON value")
	mustReject(t, "object then a stray ] (missed by dec.More)", `{}]`, "after the JSON value")
	mustReject(t, "object then a stray } (missed by dec.More)", `{"a":1}}`, "after the JSON value")
	mustReject(t, "string then a stray ]", `"a"]`, "after the JSON value")
	mustCanonicalise(t, "trailing white space is fine", "{\"a\":1} \n\t", `{"a":1}`)
}

// No member name twice in one object, at any depth, compared after escapes
// are read (so "a" and "a" are the same name).
//
// Expected to fail on the code before the fix: encoding/json kept the last
// value and the duplicate vanished from the canonical form.
func TestTransformRefusesDuplicateMemberNames(t *testing.T) {
	mustReject(t, "top level", `{"a":1,"a":2}`, `duplicate member name "a"`)
	mustReject(t, "inside an object inside an array", `[{"x":{"b":1,"c":2,"b":3}}]`, `duplicate member name "b"`)
	mustReject(t, "the same name written two ways", `{"a":1,"a":2}`, `duplicate member name "a"`)
	mustCanonicalise(t, "the same name in two different objects is fine", `[{"a":1},{"a":2}]`, `[{"a":1},{"a":2}]`)
}

// Input must be valid UTF-8, and a \u escape for half of a surrogate pair must
// be part of a pair. A valid pair is one character.
//
// Expected to fail on the code before the fix: encoding/json replaced the bad
// byte and the lone surrogates with U+FFFD, so different inputs signed alike.
func TestTransformRefusesInvalidUTF8AndLoneSurrogates(t *testing.T) {
	mustReject(t, "invalid UTF-8 byte in a string", "\"a\xffb\"", "invalid UTF-8")
	mustReject(t, "invalid UTF-8 byte in a member name", "{\"k\xc3\":1}", "invalid UTF-8")
	mustReject(t, "lone high surrogate", `"\ud800"`, "lone surrogate")
	mustReject(t, "high surrogate followed by a plain character", `"\ud800x"`, "lone surrogate")
	mustReject(t, "high surrogate followed by another escape", `"\ud800A"`, "lone surrogate")
	mustReject(t, "lone low surrogate", `"\udc00"`, "lone surrogate")
	mustReject(t, "lone surrogate in a member name", `{"\udfff":1}`, "lone surrogate")
	mustCanonicalise(t, "a valid surrogate pair is one character", `"😀"`, "\"\U0001F600\"")
	mustCanonicalise(t, "a valid pair in upper case hex", `"😀"`, "\"\U0001F600\"")
	mustCanonicalise(t, "an escaped backslash before u is not an escape", `"\\ud800"`, `"\\ud800"`)
}

// Numbers are integers only. The canonical form never writes a fraction, so
// the input rule is the plain one a second implementation can meet: the value
// must be an integer, and it must lie within plus or minus (2^53 - 1), the
// range every binary64 reader holds exactly. An integer may be written in any
// form that denotes it (100, 1.5e2, 100.0); a fraction (0.1, 0.5, 2.5E-1) or
// an exponent that denotes one is refused, and the error names the rule so a
// peer can see what to fix.
//
// Expected to fail on the code before the fix: the rule was "the value must
// be exactly a binary64 value", which accepted 0.5 and 2^-20.
func TestTransformAcceptsOnlyIntegersInTheSafeRange(t *testing.T) {
	for _, n := range []string{
		"9007199254740993", "-9007199254740993", // beyond the safe range
		"9007199254740992", "-9007199254740992", // exact, but outside the safe range
		"1e21", "1e400", "-1e400", // beyond the range, the last two beyond binary64 too
		"1e999999999", // absurd exponent, refused without building the number
		// Fractions, including ones binary64 holds exactly: numbers are
		// integers only.
		"0.1", "1e-7", "1.00000000000000000001", "1e-400",
		"0.5", "0.0625", "2.5E-1", "9.5367431640625e-7",
		"9007199254740990.5",
	} {
		mustReject(t, n, `{"n":`+n+`}`, n)
	}
	// The refusal names the rule, not just the number.
	for _, n := range []string{"0.5", "0.1", "1e-7"} {
		if _, err := Transform([]byte(`{"n":` + n + `}`)); err == nil || !strings.Contains(err.Error(), "numbers are integers only") {
			t.Errorf("%s was refused without naming the rule (numbers are integers only): %v", n, err)
		}
	}
	if _, err := Transform([]byte(`{"n":1e21}`)); err == nil || !strings.Contains(err.Error(), "within plus or minus (2^53 - 1)") {
		t.Errorf("1e21 was refused without naming the range: %v", err)
	}
	for in, want := range map[string]string{
		"9007199254740991":  "9007199254740991",
		"-9007199254740991": "-9007199254740991",
		"100":               "100",
		"1.5e2":             "150",
		"100.0":             "100",
		"-0":                "0",
	} {
		mustCanonicalise(t, in, `{"n":`+in+`}`, `{"n":`+want+`}`)
	}
}

// What the review found sound must stay exactly as it is. Already covered by
// TestTransform in jcs_test.go: member names sorted by UTF-16 code units
// (including a non-ASCII name and a control character), escape convergence
// (\u000a becomes \n), no escaping of < & >, and -0 becoming 0. Added here:
// array order, no Unicode normalisation, and an absent member against a null
// one.
func TestTransformKeepsWhatWasSound(t *testing.T) {
	mustCanonicalise(t, "array order is kept", `[3,1,2]`, `[3,1,2]`)
	mustCanonicalise(t, "a precomposed e-acute stays as written", "\"é\"", "\"é\"")
	mustCanonicalise(t, "e plus a combining accent stays as written", "\"é\"", "\"é\"")
	mustCanonicalise(t, "an empty object", `{}`, `{}`)
	mustCanonicalise(t, "a null member is not the same as no member", `{"n":null}`, `{"n":null}`)
	mustCanonicalise(t, "the same escape written two ways converges", `"A\t"`, `"A\t"`)
}
