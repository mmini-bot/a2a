// Package jcs implements the JSON Canonicalization Scheme (RFC 8785) used for
// every signed document: envelopes, receipts, rosters.
package jcs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Marshal encodes v with encoding/json and returns its canonical form.
func Marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Transform(raw)
}

// Transform returns the canonical form of a JSON text.
func Transform(raw []byte) ([]byte, error) {
	x, err := Decode(raw)
	if err != nil {
		return nil, err
	}
	return Encode(x)
}

// Decode parses one JSON text keeping numbers exact, and refuses every input
// that two readers could take for different documents, or that would make two
// different texts canonicalise alike:
//   - anything but white space after the one JSON value;
//   - a member name used twice in one object, at any depth (compared after
//     escapes are read, so "a" and "a" are the same name);
//   - input that is not valid UTF-8, and a \u escape for half of a surrogate
//     pair that is not part of a pair (valid pairs are one character);
//   - a number whose value is not exactly a binary64 value, or lies outside
//     plus or minus (2^53 - 1) (see checkNumber);
//   - nesting deeper than maxDepth.
//
// What it accepts decodes exactly as before.
func Decode(raw []byte) (any, error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("jcs: invalid UTF-8 at byte %d", firstInvalidUTF8(raw))
	}
	if err := checkSurrogates(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	x, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	end := dec.InputOffset()
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("jcs: data after the JSON value at byte %d; exactly one value is allowed", end)
	}
	return x, nil
}

// maxDepth bounds how deeply arrays and objects may nest. No signed document
// comes near it; it keeps a hostile input from using unbounded stack.
const maxDepth = 512

// decodeValue reads one value from the token stream.
func decodeValue(dec *json.Decoder, depth int) (any, error) {
	at := dec.InputOffset()
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("jcs: not valid JSON near byte %d: %w", at, err)
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth >= maxDepth {
			return nil, fmt.Errorf("jcs: nesting deeper than %d levels at byte %d", maxDepth, at)
		}
		switch t {
		case '{':
			m := map[string]any{}
			for dec.More() {
				kat := dec.InputOffset()
				kt, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("jcs: not valid JSON near byte %d: %w", kat, err)
				}
				key, ok := kt.(string)
				if !ok {
					return nil, fmt.Errorf("jcs: expected a member name near byte %d", kat)
				}
				if _, dup := m[key]; dup {
					return nil, fmt.Errorf("jcs: duplicate member name %s near byte %d", quoteShort(key), kat)
				}
				v, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				m[key] = v
			}
			if _, err := dec.Token(); err != nil { // the closing }
				return nil, fmt.Errorf("jcs: not valid JSON near byte %d: %w", dec.InputOffset(), err)
			}
			return m, nil
		case '[':
			a := []any{}
			for dec.More() {
				v, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			if _, err := dec.Token(); err != nil { // the closing ]
				return nil, fmt.Errorf("jcs: not valid JSON near byte %d: %w", dec.InputOffset(), err)
			}
			return a, nil
		}
		return nil, fmt.Errorf("jcs: unexpected %q near byte %d", rune(t), at)
	case json.Number:
		if err := checkNumber(string(t)); err != nil {
			return nil, fmt.Errorf("%w (near byte %d)", err, at)
		}
		return t, nil
	default: // string, bool or nil
		return t, nil
	}
}

// maxSafe is 2^53 - 1, the largest integer every binary64 reader holds
// exactly, together with all the integers below it.
var maxSafe = new(big.Rat).SetInt64(1<<53 - 1)

// checkNumber is the number rule: the value a number is written as must be
// exactly a binary64 value, and lie within plus or minus (2^53 - 1). So any
// integer in that range is accepted however it is written (100, 1.5e2,
// 100.0), as is a fraction with an exact binary value (0.5, 0.0625); a number
// binary64 would round (0.1, 1e-7, 9007199254740993) or that lies beyond the
// range (2^53, 1e21) is refused. Every accepted number therefore converts to
// binary64 without loss, and its canonical form is unchanged from before. An
// exponent beyond 400 is refused before the value is built: no number with
// one can pass the rule, and building it could take unbounded memory.
func checkNumber(s string) error {
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		if e, err := strconv.Atoi(s[i+1:]); err != nil || e > 400 || e < -400 {
			return fmt.Errorf("jcs: number %s is outside the range plus or minus (2^53 - 1)", quoteShort(s))
		}
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return fmt.Errorf("jcs: %s is not a number", quoteShort(s))
	}
	if new(big.Rat).Abs(r).Cmp(maxSafe) > 0 {
		return fmt.Errorf("jcs: number %s is outside the range plus or minus (2^53 - 1)", quoteShort(s))
	}
	if _, exact := r.Float64(); !exact {
		return fmt.Errorf("jcs: number %s has no exact binary64 value and would be rounded", quoteShort(s))
	}
	return nil
}

// quoteShort quotes s for an error message, cut to a readable length so an
// error never carries a whole document.
func quoteShort(s string) string {
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	return strconv.Quote(s)
}

// firstInvalidUTF8 returns the offset of the first byte that is not valid
// UTF-8.
func firstInvalidUTF8(b []byte) int {
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			return i
		}
		i += size
	}
	return len(b)
}

// checkSurrogates refuses a \u escape inside a string for half of a UTF-16
// surrogate pair unless it is the high half immediately followed by an
// escaped low half. encoding/json would quietly turn such an escape into
// U+FFFD. Other malformed escapes are left for the parser to report.
func checkSurrogates(raw []byte) error {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			inString = c == '"'
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' || i+1 >= len(raw) {
			continue
		}
		if raw[i+1] != 'u' {
			i++ // a one-character escape such as \" or \\: skip what it escapes
			continue
		}
		v, ok := hex4(raw, i+2)
		if !ok {
			continue
		}
		switch {
		case v >= 0xd800 && v <= 0xdbff:
			if i+11 < len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' {
				if w, ok := hex4(raw, i+8); ok && w >= 0xdc00 && w <= 0xdfff {
					i += 11 // a valid pair
					continue
				}
			}
			return fmt.Errorf("jcs: lone surrogate escape \\u%04x at byte %d", v, i)
		case v >= 0xdc00 && v <= 0xdfff:
			return fmt.Errorf("jcs: lone surrogate escape \\u%04x at byte %d", v, i)
		}
		i += 5
	}
	return nil
}

// hex4 reads four hex digits at b[i:].
func hex4(b []byte, i int) (rune, bool) {
	if i+4 > len(b) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(b[i:i+4]), 16, 32)
	return rune(n), err == nil
}

// Encode writes a decoded value canonically.
func Encode(x any) ([]byte, error) {
	var b bytes.Buffer
	if err := write(&b, x); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func write(b *bytes.Buffer, x any) error {
	switch v := x.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if v {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		f, err := strconv.ParseFloat(string(v), 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return fmt.Errorf("jcs: bad number %q", v)
		}
		b.WriteString(es6(f))
	case float64:
		b.WriteString(es6(v))
	case string:
		writeString(b, v)
	case []any:
		b.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, k)
			b.WriteByte(':')
			if err := write(b, v[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("jcs: unsupported type %T", x)
	}
	return nil
}

func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func writeString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	b.WriteByte('"')
}

// es6 formats a float64 as ECMAScript Number.prototype.toString does.
func es6(f float64) string {
	if f == 0 {
		return "0"
	}
	if f < 0 {
		return "-" + es6(-f)
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expS, _ := strings.Cut(s, "e")
	digits := strings.Replace(mant, ".", "", 1)
	exp, _ := strconv.Atoi(expS)
	k, n := len(digits), exp+1
	switch {
	case k <= n && n <= 21:
		return digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return "0." + strings.Repeat("0", -n) + digits
	default:
		e := n - 1
		sign := "+"
		if e < 0 {
			sign, e = "-", -e
		}
		m := digits[:1]
		if k > 1 {
			m += "." + digits[1:]
		}
		return m + "e" + sign + strconv.Itoa(e)
	}
}
